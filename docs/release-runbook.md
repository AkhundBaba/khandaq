# Release and content publishing runbook

How Al-Khandaq releases, daily content bundles and update freshness get from
this repository to users, and what the owner does by hand. The file formats
are in `packaging/UPDATES.md` (the contract with the agent); the keys are in
`docs/admin-guide.md` §21. This runbook replaces §21.2–21.3 for releases made
with the pipeline.

Publishing requires separately configured signing custody, storage credentials
and release approvals. The public source repository runs verification checks;
its copies of production publishing workflows are documentation templates under
`packaging/workflow-templates/`. They are not active update-publishing jobs.
Official downloads and update channels remain managed separately from public
source contributions.

## Mac application deployment from the local machine

Developer ID signing, notarization and stapling have passed on the Apple
Silicon validation Mac using team `5RYFRF633G` and the locally configured
`khandaq-notary` keychain profile. Internal installers use the debug profile.
Public coverage and remaining runtime limitations are summarised in
[macos-parity.md](macos-parity.md); detailed validation records are retained internally.

1. Complete the existing offline key ceremony in O2 and
   [release-signing.md](release-signing.md). Commit the public keys for
   release updates, content, timestamps, recovery, licences and release files.
   The production builder checks these keys. Keep the private release,
   recovery, licence and release-file keys under their offline custody process.
2. Choose the pilot channel and architecture and record the Mac release
   decision described in [macos.md](macos.md). The current runtime evidence
   covers Apple Silicon. The updater identifies Macs as `macos-universal`,
   so its channel artifact needs a universal build. An Apple Silicon-only
   pilot can use a direct installer download with its architecture stated.
3. On the packaging Mac, configure the existing Developer ID identities and
   keychain profile, then prepare the release-profile signing kit.

   ```sh
   export KHANDAQ_MACOS_APP_IDENTITY='Developer ID Application: Musawer MURADI (5RYFRF633G)'
   export KHANDAQ_MACOS_INSTALLER_IDENTITY='Developer ID Installer: Musawer MURADI (5RYFRF633G)'
   export KHANDAQ_MACOS_NOTARY_PROFILE=khandaq-notary
   export KHANDAQ_RELEASE_BUILD=1
   export KHANDAQ_MACOS_D5=approved
   bash packaging/build-macos.sh --prepare-signing
   ```

   For a universal release add `--universal` during preparation and resumption.
   Follow the offline signature handoff and `--signing-kit` resumption in
   [macos.md](macos.md). Send the final, stapled package's
   `SHA256SUMS-macos.txt` offline for its release-file signature as well.
4. Verify the returned checksum signature with `khandaq-licence verify-file`,
   the checksum with `shasum -a 256 -c SHA256SUMS-macos.txt`, the installer
   signature with `pkgutil --check-signature`, its ticket with
   `xcrun stapler validate`, and Gatekeeper with
   `spctl --assess --type install --verbose=2`. Retain the source commit,
   architecture, checksums and Apple submission records with the release.
5. Finish the clean-machine pilot checks recorded in the Mac validation
   report. Keep the previous signed installer available for recovery.
6. Configure the bucket and download domain in O1. The existing uploader
   works locally with the AWS CLI and bucket-scoped credentials supplied in
   the environment. Stage the approved package, checksum and checksum
   signature under `releases/<version>/`. Review its upload plan, then upload
   the same tree.

   ```sh
   python3 crates/khandaq-publish/scripts/r2.py upload \
     --src /absolute/path/to/stage --dest s3://khandaq-updates/al-khandaq --plan
   python3 crates/khandaq-publish/scripts/r2.py upload \
     --src /absolute/path/to/stage --dest s3://khandaq-updates/al-khandaq
   ```

   Download the public files into a fresh directory and repeat the checksum,
   signature and Gatekeeper checks. The resulting package URL can be shared
   with pilot users independently of the website.

Automatic updates additionally need the offline-signed channel manifest,
the online timestamp signature and a scheduled timestamp refresh described
below. Apply these through the existing publishing commands on the chosen
operator machine while hosted Actions remain unavailable. Channel writes
must run serially. The Mac channel must preserve package-variant selection
and pass signed version-to-version update and rollback testing before an
automatic rollout. The first direct-download pilot can complete those checks
before the update channel is enabled.

## Linux release from a local build

While hosted Actions are unavailable, a Linux release is built on an Ubuntu
or WSL machine and signed in two short offline sessions, like the Mac one.
The `.deb` carries the signed list of its own programs, so that list is
signed first; SHA256SUMS, the apt/yum indexes and the channel manifest then
sign the finished `.deb`. The scripts are in `packaging/linux/`:

| Step | Where | Command |
|---|---|---|
| 1. stage 1 kit | build machine, **in the Ubuntu 22.04 chroot** | `KHANDAQ_RELEASE_BUILD=1 SOURCE_DATE_EPOCH=<commit time> CARGO_TARGET_DIR=~/.cache/khandaq-target-jammy sudo -E bash packaging/linux/jammy-chroot.sh run -- bash packaging/linux/release-kit.sh stage1 --work <dir>` |
| 2. sign the binaries list | offline | `bash sign-release.sh stage1 --kit linux-<v>-stage1 --files-key <release-files.key>` |
| 3. stage 2 kit | build machine | `... release-kit.sh stage2 --work <dir> --sig <returned .sig> [--rpm]` |
| 4. sign the release | offline | `bash sign-release.sh stage2 --kit linux-<v>-stage2 --out <new dir> --files-key ... --release-key ... --timestamp-key ... --archive-key <uid> --sequence <live + 1>` |
| 5. upload | online | `bash packaging/linux/publish-release.sh --signed <dir>` (plan), then again with `--upload` |
| 6. check | anywhere | `publish-release.sh --upload` runs `check-public-release.sh`; run it again any time |

Build the binaries on Ubuntu 22.04, the oldest supported release. Built on
24.04, Rust's standard library names `GLIBC_2.39` (weakly, for
`pidfd_spawnp`), and on 22.04 and Debian 12 every command then prints
``weak version `GLIBC_2.39' not found`` (Linux 1.0.2 has this). On a newer
Ubuntu or WSL, `packaging/linux/jammy-chroot.sh` gives a 22.04 build root
(`sudo bash packaging/linux/jammy-chroot.sh setup` once, about 1.3 GB; needs
`debootstrap`). Your home folder, toolchain and cargo cache are shared with
it; give it a target folder of its own. A release build (`KHANDAQ_RELEASE_BUILD=1`)
now stops when a binary names a glibc version above 2.35 or above what the
package depends on. Stages 2 to 6 run outside the chroot.

Stage 2 keeps every artifact of the live channel manifest (the Mac `pkg`
and `pkg-agent`, verified against the live signatures when the kit is made
and again offline) and adds the Linux `.deb` (and `.rpm` with `--rpm`). It
signs the manifest's first timestamp with the timestamp key: the daily
Cloudflare Worker refreshes only a timestamp that already names the manifest
on the bucket, so a new manifest uploaded without its own timestamp would
make every refresh fail. With it, the Worker needs no change. Everything is
verified against the committed production public keys before stage 2
finishes; `--generate-archive-key` makes the OpenPGP archive key the first
time (record its fingerprint as `KQ_ARCHIVE_KEY_FPR` and commit the public
key). Upload on the day of signing, away from the 03:00 UTC Worker run:
`publish-release.sh` refuses when the bucket's timestamp is already newer
than the signed one, or the channel's sequence is not older.

## Windows release with the self-signed certificate

Until Akhund Baba has an organisation code-signing certificate, Windows
releases are Authenticode-signed with a self-signed certificate the owner
makes and keeps offline like the other keys. Windows shows "Unknown
publisher" for it (as for an unsigned file), so SmartScreen still warns on
download. Al-Khandaq's agent accepts it for updates only because its
SHA-256 thumbprint is pinned in `crates/khandaq-update/keys/authenticode.sha256`:
a signature whose only fault is the untrusted root passes when, and only
when, the leaf certificate is pinned. Nothing is added to Windows' trusted
roots. Later, pin the organisation certificate next to it, ship one release
signed with the old one, then sign with the new one.

The offline machine is the Mac (`brew install osslsigncode`; OpenSSL 3 comes
with it). The scripts are `packaging/windows/sign-windows.sh` (offline) and
`packaging/windows/release-kit.ps1` (this Windows build machine):

| Step | Where | Command |
|---|---|---|
| 0. certificate (once) | offline | `bash sign-windows.sh make-cert --out <key USB folder>`; bring back `codesign.cer` and `codesign.sha256` only, put the thumbprint in `authenticode.sha256`, commit |
| 1. stage 1 kit | build machine | `.\packaging\windows\release-kit.ps1 -Stage stage1 -Work <dir>` (full release build, about 30 min) |
| 2. sign the programs | offline | `bash sign-windows.sh stage1 --kit windows-<v>-stage1 --cert codesign.crt --cert-key codesign.key --files-key <release-files.key>` |
| 3. stage 2 kit | build machine | `.\packaging\windows\release-kit.ps1 -Stage stage2 -Work <dir> -Signed <returned kit>` |
| 4. sign the MSI and the channel | offline | `bash sign-windows.sh stage2 --kit windows-<v>-stage2 --out <new dir> --cert ... --cert-key ... --files-key ... --release-key ... --timestamp-key ... --sequence <live + 1>` |
| 5. upload | online | `bash packaging/linux/publish-release.sh --signed <dir>` (plan), then again with `--upload` |

Stage 1 signs the five programs and the list of them
(`khandaq-binaries.sha256`, release-file key) that the agent checks at every
start; stage 2 builds the MSI from exactly those signed programs. The
signatures carry no RFC 3161 timestamp, because the signing machine is
offline: they verify until the certificate expires (10 years by default),
so make a new certificate, and pin it, well before then. Stage 2 keeps every
artifact of the live channel (Mac and Linux, verified when the kit is made
and again offline) and adds the MSI; it is uploaded as for Linux, on the day
of signing, away from the 03:00 UTC timestamp run.

## The pieces

For the current Mac deployment, `khandaq-timestamp-refresh` on Cloudflare runs
release freshness at 03:00 UTC and content freshness at 03:05 UTC daily. The
timestamp seed is a Worker secret. Release and content publishing keys remain
offline. The GitHub workflows below describe the repository pipeline templates;
they are not the active Mac content publishing service. Freshness renewal does
not generate new detection data: the operator must publish fresh signed content
at least weekly and maintain its individual datasets.

| What | Where | Runs | Holds which key |
|---|---|---|---|
| **Release 1: build** | `.github/workflows/release.yml` | on a `v*` tag | none |
| offline signing, stage 1 | `packaging/build-signed-release.ps1 -Stage binaries` | owner, offline | code-signing certificate, release-file key |
| **Release 2: package** | `.github/workflows/release-package.yml` | owner starts it | none |
| offline signing, stage 2 | `packaging/build-signed-release.ps1 -Stage publish` | owner, offline | certificate, release-file key, **release key**, archive (OpenPGP) key |
| **Release 3: publish** | `.github/workflows/release-publish.yml` | owner starts it, `release` environment | timestamp key (online), bucket token |
| **Updates: daily timestamp** | `.github/workflows/release-timestamp.yml` | daily 03:17 UTC | timestamp key, bucket token |
| **Updates: daily content** | `.github/workflows/content.yml` | daily 04:41 UTC | content key, timestamp key, bucket token |
| bucket upload | `crates/khandaq-publish/scripts/r2.py` | in the workflows | — |
| mirror export | `crates/khandaq-publish/scripts/mirror.py` | administrators | none |

Why two offline sessions per release, not one: signatures nest. The MSI and
the .deb/.rpm carry `khandaq-binaries.sha256` and its signature *inside* them
(the agent checks its own programs against it), and the Windows programs
inside the MSI are Authenticode-signed. The update manifest, SHA256SUMS and
the apt/yum indexes then sign the *finished* packages. So the binaries are
signed first, CI packages exactly those binaries, and the packages are signed
second. The only alternative is building the packages on the signing machine,
which loses the reproducible CI build. Each offline session is one command.

The three workflows that write the bucket (`release-publish`,
`release-timestamp`, `content`) share the concurrency group `bucket-writes`,
so a timestamp is never signed for a manifest that is being replaced.

## One-time setup (owner)

### O1: Cloudflare (bucket, domain)

As of 2026-11-18, the owner has configured bucket `khandaq-downloads` with custom
domain `downloads.al-khandaq.com`, minimum TLS 1.2 and Always Use HTTPS. Manual
Mac pilot downloads are verified under `/releases/1.0.0/`. The local AWS CLI
profile `khandaq-r2` has successfully listed and uploaded this bucket's release
objects. Versioned release objects carry immutable one-year cache headers.

1. Create bucket `khandaq-downloads` using Standard storage.
2. Connect custom domain `downloads.al-khandaq.com` through the bucket's
   Settings → Custom Domains, set minimum TLS 1.2, and enable Always Use HTTPS
   for the zone. The custom-domain connection creates its DNS record.
3. Add a Cache Rule matching `http.host eq "downloads.al-khandaq.com"`. Select
   Eligible for cache, Edge TTL “Use cache-control header if present, bypass
   cache if not”, and Browser TTL “Respect origin TTL”. Each object's metadata
   then determines its freshness.
4. Create an R2 API token with **Object Read & Write**, scoped to this bucket.
   Enter its Access Key ID and Secret Access Key directly into
   `aws configure --profile khandaq-r2`, using region `auto` and output `json`.
   Publishing commands use `AWS_PROFILE=khandaq-r2`, `AWS_DEFAULT_REGION=auto`
   and `S3_ENDPOINT=https://<account id>.r2.cloudflarestorage.com`.
5. Optional, for the licensed Bahij fonts in release builds: a second,
   private bucket (no public domain) with the font files under a prefix, and
   a read-only token for it.

Nothing in the code is Cloudflare-specific: any S3-compatible service works
with the same variables.

The signed-channel base is
`https://downloads.al-khandaq.com/al-khandaq`, corresponding to bucket prefix
`al-khandaq/`. Release channel files live under `stable/`, and content channel
files under `content/stable/` relative to that base. The initial Mac release
channel is published and verifies through its public HTTPS URLs. The owner's
installed pilot explicitly configures this new URL and reports `up_to_date`.
The 1.0.0 installer's compiled default is the legacy address
`https://updates.akhundbaba.af/al-khandaq`; future builds need that default
migrated. Public versioned installers retain their verified
hashes while newer repository changes are prepared for the next app release.

The initial Mac channel handoff is prepared under
`dist/mac-update-signing-20261118/`. It signs release sequence 1 for the desktop
`pkg` and agent-only `pkg-agent` artifacts, then verifies their hashes and the
manifest/timestamp signatures against the production public keys. Re-running
the handoff verifies the existing channel. The manifest is valid for 180 days,
and its freshness timestamp for seven days. The owner selected a daily Cloudflare
Worker for timestamp refresh. The implementation and owner-assisted secret
provisioning helper are in
`crates/khandaq-publish/cloudflare-timestamp/`. Its twelve focused tests pass,
including owner secret validation, native Rust verification and real local
workerd/R2 operations. The owner completed Cloudflare authorization and timestamp
secret provisioning. Production scheduled refreshes pass native signature and
installer-hash verification, and the installed Mac reports `up_to_date` after a
fresh check. The minified Worker used 6–9 ms CPU in three observed successful
runs. The temporary verification schedule was replaced with daily 03:00 UTC,
04:00 Warsaw in winter and 05:00 in summer. The signed content channel still
requires publication and a new CPU-usage check once enabled.

The owner's current pilot was migrated through
`dist/mac-update-signing-20261118/configure-installed-agent.py`. The one-time
helper validates the edit, preserves existing settings and file permissions,
saves a root-only backup, and stops/starts the protected agent through its
service commands. Simulated tests cover a repeated run and restoration after
a failed service start. The resulting root-owned configuration uses the new
URL, and the running agent has accepted the signed public release channel.

### GitHub: environments, secrets, variables

Repository → Settings → Environments. Create three; for each, under
"Deployment branches and tags", allow only `main` (and for `release` the tag
pattern `v*`), so no other branch can reach the keys.

| Environment | Required reviewer | Secrets |
|---|---|---|
| `release` | the owner | `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `KQ_TIMESTAMP_KEY` |
| `timestamp` | none | `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `KQ_TIMESTAMP_KEY` |
| `content` | none | `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `KQ_TIMESTAMP_KEY`, `KQ_CONTENT_KEY`, optional `NVD_API_KEY` |

`KQ_TIMESTAMP_KEY` and `KQ_CONTENT_KEY` are the whole text of the key files
(`update-timestamp.key`, `update-content.key`, the `KQS1.` line and its
comments). A free NVD API key (nvd.nist.gov/developers/request-an-api-key)
makes the NVD download ten times faster.

Repository variables (Settings → Secrets and variables → Actions → Variables):

| Variable | Example | Used by |
|---|---|---|
| `S3_ENDPOINT` | `https://<account id>.r2.cloudflarestorage.com` | all bucket writers |
| `KQ_BUCKET` | `khandaq-updates` | all bucket writers |
| `KQ_PREFIX` | `al-khandaq` (default) | all bucket writers |
| `KQ_PUBLIC_URL` | `https://updates.akhundbaba.af/al-khandaq` (default) | `releases/latest.json` |
| `KQ_ARCHIVE_KEY_FPR` | the OpenPGP archive key's fingerprint | release publish (refuses another key) |
| `KQ_CHANNELS` | `stable,beta` (default) | daily timestamp |
| `KQ_FP_CORPUS` | `C:/Windows/System32/drivers;...` (default set in `content.yml`) | content |
| `KQ_FONTS_PREFIX` | `s3://khandaq-private/fonts` | release build (optional; with secrets `R2_FONTS_ACCESS_KEY_ID`/`R2_FONTS_SECRET_ACCESS_KEY` on the repository) |

Until `crates/khandaq-update/keys/timestamp.pub` and `content.pub` hold keys,
the daily workflows log a notice and do nothing. Once they hold keys, a
missing secret or variable fails the run (GitHub e-mails the failure).

### O2: keys

The key ceremony is in `docs/admin-guide.md` §21.1 (release, content,
timestamp, recovery). Add for the pipeline:

- the **release-file key** (signs SHA256SUMS and `khandaq-binaries.sha256`):
  `khandaq-licence keygen --files --out E:\keys\release-files.key`; its public
  half goes into `packaging/keys/release-files.pub`.
- the **archive key** (OpenPGP, signs the apt and yum indexes), offline next
  to the release key:

  ```bash
  export GNUPGHOME=/e/keys/gnupg      # Git for Windows' gpg: an MSYS path, not E:\...
  gpg --quick-gen-key "Al-Khandaq archive key <archive@akhundbaba.af>" ed25519 sign 3y
  gpg --with-colons --fingerprint archive@akhundbaba.af | awk -F: '/^fpr/{print $10; exit}'
  ```

  Put the fingerprint in the variable `KQ_ARCHIVE_KEY_FPR`. Back up
  `GNUPGHOME` like the other keys. Before it expires, extend it
  (`gpg --quick-set-expire`) and publish a release so the exported public key
  on the bucket is refreshed.

Commit the public halves, build the next release. Never commit a private key.

### O3: code signing

`packaging/windows/sign.ps1` signs with a certificate from the Windows store
(`KHANDAQ_SIGN_CERT_THUMBPRINT`, also hardware tokens) or a .pfx
(`KHANDAQ_SIGN_PFX`, `KHANDAQ_SIGN_PFX_PASSWORD`). Put the certificate's
SHA-256 thumbprint in `crates/khandaq-update/keys/authenticode.sha256`: the
release build fails without it, Release 2 refuses programs signed by any
other certificate, and agents refuse MSIs signed by any other certificate.

Until there is an organisation certificate, releases use a self-signed one,
made and used offline on the Mac ("Windows release with the self-signed
certificate" above).

A cloud signing service (SignPath for open source, Azure Trusted Signing)
works too: sign the files the two stages name with it, then run the rest of
the stage. That part is not scripted.

### The signing machine

Windows, offline, with: PowerShell 5.1+, Python 3, the Windows SDK's
`signtool`, Git for Windows (for `gpg`) and `khandaq-publish.exe`
(`cargo build --release -p khandaq-publish` on a trusted machine, copied
over). Online machine: `gh` (GitHub CLI) to move files to and from the draft
release.

## Bucket layout

Under `s3://<bucket>/<prefix>/`, served as `https://updates.akhundbaba.af/al-khandaq/`:

```text
<channel>/manifest.json(.sig)            release manifest (offline release key)
<channel>/timestamp.json(.sig)           daily (timestamp key)
<channel>/<version>/<package>            MSI, .deb, .rpm the manifest lists (incl. N-1)
content/<channel>/manifest.json(.sig)    content manifest (content key)
content/<channel>/timestamp.json(.sig)   daily
content/<channel>/rules/ feeds/ iocs/ sigma/   bundle files at fixed paths
                                         (rules/forge.yar plain for agents up to 1.0.2,
                                         rules/forge.kqr encoded for 1.0.3 and later)
content/<channel>/bundles/<label>.kqbundle     the last 7 bundles (offline copies, rollback points)
content/<channel>/bundles/index.json     newest first
releases/<version>/                      downloads: signed MSI, .deb, .rpm, SBOMs,
                                         SHA256SUMS-*.txt(.sig), install.sh, ADMX zip, .kqrelease
releases/latest.json                     newest stable release (for the website)
apt/dists/stable/{InRelease,Release,Release.gpg,main/binary-amd64/Packages(.gz)}
apt/pool/main/k/<package>/*.deb
apt/khandaq.sources                      deb822 source for users
yum/*.rpm, yum/repodata/*, yum/khandaq.repo
keys/khandaq-archive-keyring.{asc,gpg}   OpenPGP archive key (public)
keys/release-files.pub, keys/update-*.pub   Ed25519 public keys
```

Cache-Control (set per object by `r2.py`):

| Objects | Cache-Control |
|---|---|
| versioned packages, `releases/<v>/*`, `apt/pool/*`, `yum/*.rpm`, `yum/repodata/*` except `repomd.xml(.asc)`, `bundles/*.kqbundle` | `public, max-age=31536000, immutable` |
| `manifest.json(.sig)`, `timestamp.json(.sig)`, apt `dists/*`, `repomd.xml(.asc)`, `releases/latest.json` | `public, max-age=60, must-revalidate` |
| content files at fixed paths, `bundles/index.json`, keys, everything else | `public, max-age=300` |

Upload order (`r2.py plan`): every other file, then repository indexes
(Packages, then Release.gpg, InRelease, Release; yum repodata, then
`repomd.xml.asc`, `repomd.xml`), `releases/latest.json`, then for every
channel `manifest.json.sig`, `manifest.json`, then `timestamp.json.sig`,
`timestamp.json` last.

Content files keep fixed paths (the agent requires `sigma/` and the roles'
folders), so for a few seconds during a content upload an agent holding the
old manifest may fetch a new file, fail the hash check and retry at its next
check. That is safe (nothing unverified is used) and was accepted to keep the
layout the agent already reads.

Nothing is ever deleted except `.kqbundle` files beyond the newest 7. Old
release folders stay (N-1 rollback needs them; a few tens of MB each).

## A release, step by step

Versions are semver in `Cargo.toml`; the tag is `v<version>`. Beta first,
then stable, is the usual path.

1. **Tag.** On `main`: `git tag -s v1.1.0 && git push origin v1.1.0`.
   "Release 1: build" checks the tag against `Cargo.toml`, makes a **draft**
   GitHub release, builds the Windows programs (windows-2025) and the Linux
   binaries (ubuntu-22.04, the oldest supported glibc) with
   `KHANDAQ_RELEASE_BUILD=1`, uploads them unsigned with `BUILDINFO.json`
   (commit, toolchain, `SOURCE_DATE_EPOCH`, hashes), and rebuilds the Linux
   binaries in another folder to check they are identical (non-blocking
   until it has passed once). PDBs are a 90-day run artifact: download and
   keep them with the release records.
2. **Sign the binaries (offline).**

   ```powershell
   gh release download v1.1.0 --pattern 'kit-*' --pattern BUILDINFO.json --dir C:\rel\1.1.0\kit   # online machine
   # carry C:\rel\1.1.0\kit to the signing machine
   $env:KHANDAQ_SIGN_CERT_THUMBPRINT = '<sha1 thumbprint>'
   .\packaging\build-signed-release.ps1 -Stage binaries -Kit C:\rel\1.1.0\kit -Out C:\rel\1.1.0\signed1 `
       -FilesKey E:\keys\release-files.key
   ```

   It checks the kit against `BUILDINFO.json`, Authenticode-signs the five
   Windows programs, writes and signs both `khandaq-binaries.sha256` files,
   and leaves `signed-binaries.zip`.
3. **Package.** Online: `gh release upload v1.1.0 C:\rel\1.1.0\signed1\signed-binaries.zip`,
   then `gh workflow run release-package.yml -f tag=v1.1.0`. It verifies the
   signatures with `packaging/keys/release-files.pub`, that the Linux
   binaries are byte for byte the tag's and the Windows programs carry the
   pinned certificate, then builds the MSI (WiX), .deb and .rpm around those
   files, the CycloneDX SBOMs, and unsigned apt/yum repositories, and adds
   `release-kit.json` to the draft.
4. **Sign the packages (offline).** Find the channel's current sequence in
   `https://updates.akhundbaba.af/al-khandaq/stable/manifest.json`; use a higher one.

   ```powershell
   gh release download v1.1.0 --dir C:\rel\1.1.0\pkg --pattern '*'   # online machine
   $env:GNUPGHOME = '/e/keys/gnupg'
   .\packaging\build-signed-release.ps1 -Stage publish -Kit C:\rel\1.1.0\pkg -Out C:\rel\1.1.0\signed2 `
       -FilesKey E:\keys\release-files.key -ReleaseKey E:\keys\update-release.key `
       -RepoKey archive@akhundbaba.af -Channel beta -Sequence 43 -Rollout 100 -MinVersion 1.0.0 `
       -Notes "Faster scans" -NotesUrl https://akhundbaba.af/al-khandaq/changelog `
       -Previous 'windows-x86_64:msi:1.0.0:C:\rel\1.0.0\AlKhandaq-1.0.0-x64.msi', 'linux-x86_64:deb:1.0.0:C:\rel\1.0.0\khandaq_1.0.0-1_amd64.deb'
   ```

   It checks the packages against `release-kit.json`, Authenticode-signs the
   MSI (and refuses a certificate that is not pinned), writes and signs
   `SHA256SUMS-windows.txt` and `SHA256SUMS-linux.txt`, signs the apt and yum
   indexes, signs the update manifest (`khandaq-publish release`), writes the
   winget manifests from the signed MSI, and leaves `signed-release.zip`.
   `-Security` marks a security release (home machines install it the same
   night). Keep `C:\rel\<version>\` (offline): the next release lists these
   packages with `-Previous`.
5. **Publish.** Online: `gh release upload v1.1.0 C:\rel\1.1.0\signed2\signed-release.zip`,
   then `gh workflow run release-publish.yml -f tag=v1.1.0 -f channel=beta`
   and approve the `release` environment. It verifies everything again (sums
   and their signatures, the manifest and a fresh timestamp exactly as an
   agent, the repository signatures against `KQ_ARCHIVE_KEY_FPR`), fetches
   the N-1 packages from the bucket, builds the `.kqrelease` offline bundle,
   uploads the tree in order, attaches the signed files to the GitHub release
   and publishes it (a pre-release on `beta`). It refuses an output of
   `-DryRun`.
6. **winget** (stable only). Download the run's `winget-v1.1.0` artifact and
   submit: `wingetcreate submit manifests\a\AkhundBaba\AlKhandaq\1.1.0`
   (or a manual PR to microsoft/winget-pkgs with `PULL_REQUEST.md` as the
   description). Check with `winget validate --manifest <folder>` first. The
   first submission of a new package gets a human review at Microsoft.
7. **Widen, halt, promote.** Offline, from the published channel folder
   (download `stable/manifest.json` and `.sig`):
   `khandaq-publish resign --kind release --dir <folder> --key E:\keys\update-release.key --sequence <next> --rollout 50`
   (or `--halt`, `--resume`), upload the two files with
   `python r2.py upload --src <tree> --dest s3://...` from a trusted
   machine, or re-run step 5. The daily timestamp picks the new manifest up;
   to make it immediate, run "Updates: daily timestamp" by hand. Promotion to
   stable = step 4 again with `-Channel stable` and the stable sequence, then
   step 5 with `channel=stable`.

Manifests are valid for 180 days by default (365 at most). The daily
timestamp run warns 21 days before a manifest expires: re-sign it then
(`resign` with the next sequence; nothing else changes).

## Daily timestamp

`release-timestamp.yml` signs a 7-day `timestamp.json` for each channel and
kind whose manifest is on the bucket, verifies the pair (and every artifact
the manifest lists) as an agent would, and uploads the signature, then the
timestamp. Agents stop accepting a manifest 7–8 days after the last
successful run: **a failing run must be fixed within a few days.** Run it by
hand from the Actions tab after any manifest change.

## Daily content

`content.yml` on windows-2025:

1. `fetch_feeds.py` downloads CISA KEV, FIRST EPSS, LOLDrivers, the latest
   YARA Forge core set (its SHA-256 checked against GitHub's asset digest),
   and NVD pages for every product in the vulnerability catalog. Each source
   is sanity-checked; any failure but NVD stops the run (yesterday's bundle
   stays live). Without NVD the bundle ships without the OSV subset; agents
   use the last one and warn after 14 days. The Forge rules are kept as
   `forge/yara-rules-core.kqr` (`kqrules1`-encoded): plain YARA text is
   quarantined by Defender (`Trojan:Python/RemoteShellExec.Z!MTB`), also on
   the signing machine.
2. `khandaq-publish osv-subset` turns the NVD pages into the OSV subset.
3. `khandaq-publish content` drops copyleft and non-commercial Forge rule
   sets, test-compiles the rest with the built-in rules, scans the runner's
   Windows files (drivers, PowerShell, .NET, Git): **any** hit stops the run
   and nothing is signed. It signs with the content key, timestamps, writes
   the `.kqbundle`. The rules are written only as `rules/forge.kqr`; the
   manifest lists the plain `rules/forge.yar` with that file as its signed
   `encoded` copy (`packaging/UPDATES.md`, "Encoded rules on disk"), and the
   `.kqbundle` carries the encoded copy only.
4. `publish_content.py` verifies the result as an agent would, uploads it
   (the plain `rules/forge.yar`, which agents up to 1.0.2 download, is
   decoded in memory, checked against the manifest and uploaded from
   memory; it never touches the runner's disk), updates `bundles/index.json`
   and deletes bundles beyond the newest 7. A dry run into a folder on
   Windows skips that plain file.

No plain rule text on any Windows disk of the pipeline: if Defender reports
a detection under the work folder, something wrote plain text and it is a
bug (the rules there are all `.kqr`).

Sequence numbers are the Unix time of the run; labels are `YYYY.MM.DD.HHMM`.

**A bad bundle:** `gh workflow disable content.yml`, then run "Updates: daily
content" by hand with `rollback` ticked: it re-signs the previous bundle with
a new sequence, timestamps and uploads it, and marks the bad one in
`index.json`. Agents move back at their next check. Fix the cause, then
`gh workflow enable content.yml`. On a single machine, `khandaq feeds rollback`.

A leaked content key changes rules and data on every agent, never code:
rotate it (`docs/admin-guide.md` §21.4, `rotate --role content`) and replace
the secret.

## Mirror export (air-gapped sites)

```bash
python crates/khandaq-publish/scripts/mirror.py --base https://updates.akhundbaba.af/al-khandaq \
  --out D:\khandaq-mirror --channel stable --platform windows-x86_64 \
  --verify khandaq-publish --keys crates/khandaq-update/keys
```

Copies the release and content channels (packages for the chosen platforms),
checks every file against the signed manifests, and with `--verify` checks
the signatures. Agents use the folder (or a web server or UNC share serving
it) as `[update] mirror`. Refresh it at least weekly: the timestamps inside
expire after 7 days. For one-off transfers, the `.kqrelease` in
`releases/<version>/` and the `.kqbundle` files in `content/<channel>/bundles/`
are imported with `khandaq self-update import` and `khandaq feeds import`,
which do not need fresh timestamps.

The mirror holds the YARA rules encoded only (`content/<channel>/rules/forge.kqr`),
checked against the signed manifest and decoded in memory to check the plain
hash too; a plain `forge.yar` left by an older export is removed. Agents from
1.0.3 read the encoded copy, so the antivirus on the mirror host or share
has nothing to quarantine. Agents up to 1.0.2 need the plain file: add
`--legacy-plain`, on a host whose antivirus leaves it (not Windows with
Defender). The same goes for offline bundles: `.kqbundle` files are encoded
only; `khandaq-publish bundle --kind content --legacy-plain` builds one that
also carries the plain text for 1.0.2 and earlier.

## Linux repositories (for users)

apt (Ubuntu 22.04+, Debian 12+):

```bash
sudo curl -fsSLo /usr/share/keyrings/khandaq-archive-keyring.gpg https://downloads.al-khandaq.com/al-khandaq/keys/khandaq-archive-keyring.gpg
sudo curl -fsSLo /etc/apt/sources.list.d/khandaq.sources https://downloads.al-khandaq.com/al-khandaq/apt/khandaq.sources
sudo apt update && sudo apt install khandaq
```

dnf (Fedora, RHEL 9 and compatible):

```bash
sudo curl -fsSLo /etc/yum.repos.d/khandaq.repo https://downloads.al-khandaq.com/al-khandaq/yum/khandaq.repo
sudo dnf install khandaq
```

The yum repository signs its metadata (`repo_gpgcheck=1`), which lists every
package's SHA-256; the .rpm files carry no RPM signature (`gpgcheck=0`).
Signing the .rpm files themselves needs `rpmsign` on the signing machine
and is not done yet. The repositories hold the current release only.

## Checking a download

```bash
khandaq-licence verify-file --keys release-files.pub SHA256SUMS-windows.txt   # or khandaq-publish verify-files
sha256sum -c SHA256SUMS-windows.txt --ignore-missing
```

On Windows, also check the MSI's Authenticode signature: right-click →
Properties → Digital Signatures, publisher "Akhund Baba".

## When something fails

| Symptom | Do |
|---|---|
| Release 1 fails at "cargo build" with an empty-key error | O2/O3 not done: keys or `authenticode.sha256` missing. Intended. |
| Release 2 "verify" fails | The signed binaries are not the tag's, or the wrong file key: redo stage 1 from a fresh download. |
| Release 3 "Stage" fails on the archive key | `KQ_ARCHIVE_KEY_FPR` differs from the key that signed: check `GNUPGHOME`/`-RepoKey`. |
| Release 3 fails after "Upload to the bucket" | The bucket is complete; finish the GitHub release by hand (`gh release edit vX --draft=false`). |
| Daily timestamp fails | Fix within days (bucket token, secret, a manifest that no longer verifies). Agents raise `agent.update.stale` after 14 days without a valid manifest. |
| Content fails on a false positive | Expected protection: nothing was published. Find the rule in the log; it is usually a new Forge rule. Wait for upstream or add the rule to the filter. |
| Content fails on a feed | Yesterday's bundle stays live; re-run later. |

## Dry run (2026-11-13)

Everything after the CI builds, run locally on the development PC (Windows 11,
Git Bash, PowerShell 5.1, WSL Ubuntu 24.04 for the .deb and apt index) with
`khandaq-publish` from this branch (release build):

- **Keys:** release, content, timestamp, recovery and release-file keys made
  with `khandaq-publish keygen` in a temporary folder, and a throwaway
  OpenPGP archive key in a temporary `GNUPGHOME`. Their public halves went
  into a temporary `keys/` folder passed with `--keys`; the repository's key
  files stayed empty. All were deleted afterwards. Nothing was committed.
- **Bucket:** a local folder (`<dry>/bucket/al-khandaq`) through the same
  `r2.py` code path as R2, minus the `aws s3api` calls (those are unit-tested
  for their arguments only). No local S3 server was used.
- **Packages:** stand-ins. The "Release 1" kit held dummy Windows and Linux
  programs; the "Release 2" kit a dummy MSI, a real (tiny) .deb built with
  `dpkg-deb`, SBOM stand-ins and the real `install.sh`; the apt repository
  was built by `build-repos.sh` in WSL. No .rpm (no rpm tooling here), so the
  yum half was not exercised. No code-signing certificate: the stages ran
  with `-DryRun`, which only warns about Authenticode.
- **Content:** real downloads of CISA KEV, FIRST EPSS, LOLDrivers, YARA Forge
  20261108 and NVD for two catalog products (7-Zip, Notepad++). This PC's
  antivirus deleted the Forge rule text right after the download (6A saw the
  same on runners; `content.yml` adds a Defender exclusion for the runner's
  temp folder, which was not done on this PC), so the bundle carried one own
  test rule instead; the Forge licence filter and compile are covered by the
  crate's tests and the CI detection job. The corpus was
  `C:\Windows\System32\drivers` and `C:\Program Files\Git\usr\bin`.

Problems the dry run found, fixed in commit `2af45bd`: PowerShell 5.1's
`Compress-Archive` writes `\` in zip entries (Linux `unzip` exits 1), the
Windows binary manifest has CRLF line ends (Linux `sha256sum -c` fails),
`gpgv` reads a relative `--keyring` from `GNUPGHOME`, and a mirror of one
platform could not be verified (now `khandaq-publish verify --present-only`).
Git for Windows' `gpg` needs `GNUPGHOME` as an MSYS path (`/e/keys/gnupg`).
The MSI ProductCode reader was checked separately against a real MSI.

Output (scratch paths shortened to `<dry>`, the phase-0 upload lines condensed):

```text
### 1. throwaway keys in the scratch folder (never committed)
release: 5346b5eb
content: 6687d59f
timestamp: 055476f4
recovery: 1dc15f6b
release-files: 8a626762
archive (OpenPGP): 114090C82760E54836E0513D55B4A526C8A52669

### 2. offline stage 1: build-signed-release.ps1 -Stage binaries -DryRun
  WARNING: DRY RUN: a missing code-signing certificate only warns. Never publish these files.
  Al-Khandaq 1.1.0, commit dry-run, built 2026-11-13T00:00:00Z by (local dry run)
  ==> unpack and check the kit against BUILDINFO.json
  ==> Authenticode: Windows programs
  WARNING: No code-signing certificate configured (...). Files are NOT signed (...)
  ==> khandaq-binaries.sha256 (Windows, after code signing) and its signature
  <dry>\signed1\signed\windows\khandaq-binaries.sha256.sig (key 8a626762)
  ==> khandaq-binaries.sha256 (Linux) and its signature
  <dry>\signed1\signed\linux\khandaq-binaries.sha256.sig (key 8a626762)
  Done: <dry>\signed1\signed-binaries.zip
  Next (online machine):
    gh release upload v1.1.0 "<dry>\signed1\signed-binaries.zip" --clobber
    gh workflow run release-package.yml -f tag=v1.1.0

### 3. CI 'Release 2' check of the offline signatures (as release-package.yml)
OK: v/linux/khandaq-binaries.sha256 signed by key 8a626762
OK: v/windows/khandaq-binaries.sha256 signed by key 8a626762
khandaq-agent: OK
khandaq: OK
khandaq-tray: OK
khandaq-scan-worker: OK
khandaq-agent.exe: OK
khandaq-scan-worker.exe: OK
khandaq.exe: OK
khandaq-tray.exe: OK
khandaq-app.exe: OK

### 4. offline stage 2: build-signed-release.ps1 -Stage publish -DryRun (beta, sequence 5, rollout 10)
  WARNING: DRY RUN: a missing code-signing certificate only warns. Never publish these files.
  Al-Khandaq 1.1.0, commit dry-run, built 2026-11-13T00:00:00Z by (local dry run)
  ==> check the packages against release-kit.json
  ==> Authenticode: the MSI
  WARNING: No code-signing certificate configured (...). Files are NOT signed (...)
  ==> SHA256SUMS (Windows, Linux) and their signatures
  <dry>\signed2\releases\1.1.0\SHA256SUMS-windows.txt.sig (key 8a626762)
  <dry>\signed2\releases\1.1.0\SHA256SUMS-linux.txt.sig (key 8a626762)
  ==> apt and yum repositories
  ==> update manifest (beta, sequence 5, rollout 10 %)
  note: AlKhandaq-1.1.0-x64.msi must carry an Authenticode signature by "Akhund Baba"
  Signed release manifest 1.1.0 (sequence 5, key 5346b5eb) in <dry>\signed2\channel\beta
  ==> winget manifests (from the signed MSI)
  WARNING: could not read the MSI ProductCode: Exception calling "InvokeMember" with "5" argument(s): "Type mismatch. 
  (Exception from HRESULT: 0x80020005 (DISP_E_TYPEMISMATCH))"
  winget manifests for AkhundBaba.AlKhandaq 1.1.0 in <dry>\signed2\winget\manifests\a\AkhundBaba\AlKhandaq\1.1.0 (installer SHA-256 fcb1d1846cff954f58ff56bf82c2d9cc58c56554a0fe61fb1a18ba30384b316e)
  ==> signed-release.zip
  Done: <dry>\signed2\signed-release.zip
  Next (online machine):
    gh release upload v1.1.0 "<dry>\signed2\signed-release.zip" --clobber
    gh workflow run release-publish.yml -f tag=v1.1.0 -f channel=beta

### 5. 'Release 3': stage_release.py (refuses the dry run without --allow-dry-run)
  signed-release.zip comes from a dry run (-DryRun): never publish it
  OK: stage\releases\1.1.0\SHA256SUMS-linux.txt signed by key 8a626762
  OK: stage\releases\1.1.0\SHA256SUMS-windows.txt signed by key 8a626762
  Timestamped release 1.1.0 (manifest sequence 5) with sequence 1794566259, key 055476f4, until 2026-11-20T10:37:39.400992400+00:00
  OK: release 1.1.0 sequence 5, key 5346b5eb, timestamp key 055476f4 fresh until 2026-11-20T10:37:39.400992400+00:00, expires 2027-05-12T10:37:37.259697200+00:00, rollout 10 %, 2 artifacts verified
  Offline bundle: stage\releases\1.1.0\AlKhandaq-1.1.0.kqrelease (release 1.1.0, 2 files)
  staged 1.1.0 for channel beta in stage

### 6. upload to the folder bucket (r2.py: order and cache headers)
  put  [ 0] apt/khandaq.sources  (public, max-age=60, must-revalidate)
  put  [ 0] apt/pool/main/k/khandaq/khandaq_1.1.0-1_amd64.deb  (public, max-age=31536000, immutable)
  put  [ 0] beta/1.1.0/AlKhandaq-1.1.0-x64.msi  (public, max-age=31536000, immutable)
  put  [ 0] beta/1.1.0/khandaq_1.1.0-1_amd64.deb  (public, max-age=31536000, immutable)
  put  [ 0] releases/1.1.0/AlKhandaq-1.1.0-x64.msi  (public, max-age=31536000, immutable)
  put  [ 0] releases/1.1.0/AlKhandaq-1.1.0.kqrelease  (public, max-age=31536000, immutable)
  (… 16 more phase-0 objects: keys/, releases/1.1.0/ …)
  put  [ 5] apt/dists/stable/main/binary-amd64/Packages  (public, max-age=60, must-revalidate)
  put  [ 5] apt/dists/stable/main/binary-amd64/Packages.gz  (public, max-age=60, must-revalidate)
  put  [ 7] apt/dists/stable/Release.gpg  (public, max-age=60, must-revalidate)
  put  [ 8] apt/dists/stable/InRelease  (public, max-age=60, must-revalidate)
  put  [ 9] apt/dists/stable/Release  (public, max-age=60, must-revalidate)
  put  [12] beta/manifest.json.sig  (public, max-age=60, must-revalidate)
  put  [13] beta/manifest.json  (public, max-age=60, must-revalidate)
  put  [14] beta/timestamp.json.sig  (public, max-age=60, must-revalidate)
  put  [15] beta/timestamp.json  (public, max-age=60, must-revalidate)
  31 objects uploaded to <dry>/bucket/al-khandaq

### 7. daily timestamp (refresh_timestamps.py) against the folder bucket
  Timestamped release 1.1.0 (manifest sequence 5) with sequence 1794566260, key 055476f4, until 2026-11-20T10:37:40.177199500+00:00
  OK: release 1.1.0 sequence 5, key 5346b5eb, timestamp key 055476f4 fresh until 2026-11-20T10:37:40.177199500+00:00, expires 2027-05-12T10:37:37.259697200+00:00, rollout 10 %, 2 artifacts verified
  skip stable: no manifest
  skip content/stable: no manifest
  ok beta: release 1.1.0, manifest valid 179 more days
  skip content/beta: no manifest
  2 objects uploaded to <dry>/bucket/al-khandaq

### 8. daily content (publish_content.py build): real KEV/EPSS/LOLDrivers/NVD, own rules (this PC's antivirus removed the Forge rule text), compile, corpus
  OSV subset: 51 CVEs for catalog products -> work-c1\osv_apps.json
  rules compile: 59 active with the built-in rules
  false-positive corpus: 1162 files, 0 hits
  Signed content manifest 2026.11.13.1 (sequence 1794566260, key 6687d59f) in work-c1\stage\content\beta
  Timestamped content 2026.11.13.1 (manifest sequence 1794566260) with sequence 1794566260, key 055476f4, until 2026-11-20T10:37:40.573109+00:00
  Offline bundle: work-c1\stage\content\beta\bundles\2026.11.13.1.kqbundle (content 2026.11.13.1, 5 files)
  OK: content 2026.11.13.1 sequence 1794566260, key 6687d59f, timestamp key 055476f4 fresh until 2026-11-20T10:37:40.573109+00:00, expires 2027-05-12T10:37:40.573109+00:00, rollout 100 %, 5 artifacts verified
  11 objects uploaded to <dry>/bucket/al-khandaq
  content 2026.11.13.1 (sequence 1794566260) on beta: cisa_kev.json, epss_scores.csv, loldrivers.json, osv

### 8b. a second bundle, then rollback to the first
  OK: content 2026.11.13.2 sequence 1794566264, key 6687d59f, timestamp key 055476f4 fresh until 2026-11-20T10:37:44.480931200+00:00, expires 2027-05-12T10:37:44.480931200+00:00, rollout 100 %, 5 artifacts verified
  content 2026.11.13.2 (sequence 1794566264) on beta: cisa_kev.json, epss_scores.csv, loldrivers.json, osv
  Signed content manifest 2026.11.13.1 (sequence 1794566268, key 6687d59f) in work-rb\stage\content\beta
  OK: content 2026.11.13.1 sequence 1794566268, key 6687d59f, timestamp key 055476f4 fresh until 2026-11-20T10:37:48.658279100+00:00, expires 2027-05-12T10:37:48.631618800+00:00, rollout 100 %, 5 artifacts verified
  rolled beta back from 2026.11.13.2 to 2026.11.13.1 (sequence 1794566268)
  index: 2026.11.13.1 1794566268  2026.11.13.2
  index: 2026.11.13.2 1794566264 rolled_back 
  index: 2026.11.13.1 1794566260  

### 9. mirror export (mirror.py --verify) from the folder bucket
  ok beta: release 1.1.0, 1 artifacts
  OK: release 1.1.0 sequence 5, key 5346b5eb, timestamp key 055476f4 fresh until 2026-11-20T10:37:40.177199500+00:00, expires 2027-05-12T10:37:37.259697200+00:00, rollout 10 %, 1 artifacts verified (1 not in this folder, skipped)
  ok content/beta: content 2026.11.13.1, 5 artifacts
  OK: content 2026.11.13.1 sequence 1794566268, key 6687d59f, timestamp key 055476f4 fresh until 2026-11-20T10:37:48.658279100+00:00, expires 2027-05-12T10:37:48.631618800+00:00, rollout 100 %, 5 artifacts verified

### 10. negative checks
  tampered manifest: khandaq-publish: no trusted key signed this manifest
  content key for a release: khandaq-publish: no trusted key signed this manifest
  
### bucket tree
  ./al-khandaq/apt/dists/stable/InRelease
  ./al-khandaq/apt/dists/stable/Release
  ./al-khandaq/apt/dists/stable/Release.gpg
  ./al-khandaq/apt/dists/stable/main/binary-amd64/Packages
  ./al-khandaq/apt/dists/stable/main/binary-amd64/Packages.gz
  ./al-khandaq/apt/khandaq.sources
  ./al-khandaq/apt/pool/main/k/khandaq/khandaq_1.1.0-1_amd64.deb
  ./al-khandaq/beta/1.1.0/AlKhandaq-1.1.0-x64.msi
  ./al-khandaq/beta/1.1.0/khandaq_1.1.0-1_amd64.deb
  ./al-khandaq/beta/manifest.json
  ./al-khandaq/beta/manifest.json.sig
  ./al-khandaq/beta/timestamp.json
  ./al-khandaq/beta/timestamp.json.sig
  ./al-khandaq/content/beta/bundles/2026.11.13.1.kqbundle
  ./al-khandaq/content/beta/bundles/2026.11.13.2.kqbundle
  ./al-khandaq/content/beta/bundles/index.json
  ./al-khandaq/content/beta/feeds/cisa_kev.json
  ./al-khandaq/content/beta/feeds/epss_scores.csv
  ./al-khandaq/content/beta/feeds/loldrivers.json
  ./al-khandaq/content/beta/feeds/osv_apps.json
  ./al-khandaq/content/beta/manifest.json
  ./al-khandaq/content/beta/manifest.json.sig
  ./al-khandaq/content/beta/rules/forge.yar
  ./al-khandaq/content/beta/timestamp.json
  ./al-khandaq/content/beta/timestamp.json.sig
  ./al-khandaq/keys/khandaq-archive-keyring.asc
  ./al-khandaq/keys/khandaq-archive-keyring.gpg
  ./al-khandaq/keys/release-files.pub
  ./al-khandaq/keys/update-content.pub
  ./al-khandaq/keys/update-recovery.pub
  ./al-khandaq/keys/update-release.pub
  ./al-khandaq/keys/update-timestamp.pub
  ./al-khandaq/releases/1.1.0/AlKhandaq-1.1.0-admx.zip
  ./al-khandaq/releases/1.1.0/AlKhandaq-1.1.0-windows-x64.cdx.json
  ./al-khandaq/releases/1.1.0/AlKhandaq-1.1.0-x64.msi
  ./al-khandaq/releases/1.1.0/AlKhandaq-1.1.0.kqrelease
  ./al-khandaq/releases/1.1.0/SHA256SUMS-linux.txt
  ./al-khandaq/releases/1.1.0/SHA256SUMS-linux.txt.sig
  ./al-khandaq/releases/1.1.0/SHA256SUMS-windows.txt
  ./al-khandaq/releases/1.1.0/SHA256SUMS-windows.txt.sig
  ./al-khandaq/releases/1.1.0/install.sh
  ./al-khandaq/releases/1.1.0/khandaq-1.1.0-linux-x86_64.cdx.json
  ./al-khandaq/releases/1.1.0/khandaq_1.1.0-1_amd64.deb
```
