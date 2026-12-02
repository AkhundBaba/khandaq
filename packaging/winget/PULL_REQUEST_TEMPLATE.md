New version: AkhundBaba.AlKhandaq version {version}

- Installer: {url}
- InstallerSha256: {sha256}
- Signed: Authenticode, publisher "Akhund Baba" (the same certificate as earlier versions)
- Checksums and their Ed25519 signature: `SHA256SUMS-windows.txt` and `.sig` next to the installer

Checklist (microsoft/winget-pkgs):

- [x] Have you signed the [Contributor License Agreement](https://cla.opensource.microsoft.com/microsoft/winget-pkgs)?
- [x] Is there a linked Issue? Not needed: a version update of an existing package.
- [x] Have you checked that there aren't other open [pull requests](https://github.com/microsoft/winget-pkgs/pulls) for the same manifest update/change?
- [x] This PR only modifies one (1) manifest
- [x] Have you [validated](https://github.com/microsoft/winget-pkgs/blob/master/doc/Authoring.md#validation) your manifest locally with `winget validate --manifest <path>`?
- [x] Have you tested your manifest locally with `winget install --manifest <path>`?
- [x] Does your manifest conform to the [1.9 schema](https://github.com/microsoft/winget-pkgs/tree/master/doc/manifest/schema/1.9.0)?

The installer runs as a per-machine MSI and installs a Windows service (the
agent that runs the checks). Silent install: `msiexec /i AlKhandaq-{version}-x64.msi /qn`.
