# Release signing and integrity

Every release ships these next to the packages in `dist/`:

| File | What it proves |
|---|---|
| `SHA256SUMS-windows.txt`, `SHA256SUMS-linux.txt` | The SHA-256 of every package, SBOM and `install.sh`. |
| `SHA256SUMS-*.txt.sig` | That Akhund Baba published those sums (Ed25519, offline key). |
| `*.cdx.json` | CycloneDX 1.5 SBOM of the shipped crates (`packaging/sbom.py`). |
| `symbols/*.pdb` (Windows) | Debug symbols for crash records and dumps. **Not shipped**; archive them with the release. |

Authenticode (`packaging/windows/sign.ps1`) still signs the Windows binaries
and the MSI; the SHA256SUMS signature also covers the Linux packages, the
SBOMs and `install.sh`, which Authenticode cannot.

The macOS builder’s Developer ID and notarization workflow, scanner runtime
entitlement, and Mac checksum filenames are documented in
[macos.md](macos.md#developer-id-signing-and-notarization). The builder can
export a signing kit and resume after offline integrity signatures return.

## The release-file key

A separate Ed25519 key, made with the same offline tool as licence keys but
never the same key: the tool refuses to sign release files with a key listed
in `crates/khandaq-licence/keys/release.pub` or the development key, and the
signed message carries its own domain string, so a licence signature can
never pass for a file signature or the reverse.

Production public keys are pinned in `packaging/keys/release-files.pub`.
Keep their private halves on offline storage. To generate a new pair on the
offline issuing machine, run the following command.

```
cargo run --release -p khandaq-licence --features issue -- keygen --files --out E:\release-files.key
```

Keep `release-files.key` offline with a backup, like the licence key. Put the
printed public key on its own line in `packaging/keys/release-files.pub`,
commit that, and publish the same file on the download page.

Rotation: list the old and the new public key while switching; drop the old
one once no supported release is signed with it.

## Signing a release

The build scripts sign when `KHANDAQ_SUMS_KEY` points at the key file:

```
$env:KHANDAQ_SUMS_KEY = 'E:\release-files.key'; .\packaging\build-windows.ps1
KHANDAQ_SUMS_KEY=/media/key/release-files.key packaging/build-linux.sh
```

Without it they warn and leave the sums unsigned. To sign afterwards (the key
need not touch the build machine: copy `SHA256SUMS-*.txt` to the offline
machine, sign there, copy the `.sig` back):

```
khandaq-licence sign-file --key E:\release-files.key SHA256SUMS-windows.txt
```

The signature file holds one `KQF1.` line over
`khandaq-release-file-v1\0<file name>\0<SHA-256 of the file>`, so renaming a
signed file breaks its signature.

## Verifying a download

```
khandaq-licence verify-file --keys release-files.pub SHA256SUMS-windows.txt
sha256sum -c SHA256SUMS-linux.txt                 # Linux
Get-FileHash AlKhandaq-1.0.0-x64.msi -Algorithm SHA256   # Windows: compare with the sums file
```

`verify-file` exits 0 and names the key, or exits 1.

## Release checks

`packaging/check-release.py` runs in both build scripts and in CI
(`.github/workflows/release-check.yml`). It fails the build when a binary
contains the development licence signing key (`keys/dev.key`) or a shipped
package enables the `dev-key` feature of `khandaq-licence` in a normal build.

## Symbols (Windows)

`build-windows.ps1` overrides the release profile for packaging builds:
`CARGO_PROFILE_RELEASE_STRIP=none` and `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`
(with `strip = "symbols"`, the MSVC linker writes no PDB at all) and
`/PDBALTPATH:%_PDB%`, so the executables name their PDB without the build path.
The executables carry no debug information either way; the PDBs land in
`dist\symbols\`. Keep that folder for every release: it turns the addresses in
a crash record (`crash-*.txt`, with its `image base`) into function names.

Linux packages are stripped and ship without separate debug files for now.
