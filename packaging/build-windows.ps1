<#
.SYNOPSIS
  Builds the Al-Khandaq Windows installer: release binaries, optional
  signing, the MSI (WiX v4/v5) or the Inno Setup fallback, a CycloneDX SBOM,
  the debug symbols (dist\symbols\*.pdb, never shipped) and SHA256SUMS,
  optionally signed (SHA256SUMS-windows.txt.sig), all in dist\.

  Set KHANDAQ_SUMS_KEY to the offline release-signing key file to sign
  SHA256SUMS (docs\release-signing.md).

.PARAMETER SkipBuild
  Reuse target\release binaries instead of running cargo build.

.PARAMETER Inno
  Build the Inno Setup setup.exe instead of the MSI.

.PARAMETER BinariesOnly
  Release pipeline, stage 1: build and check the binaries, copy them to
  <OutDir>\bin with unsigned-binaries.sha256, and stop. No signing, no installer.

.PARAMETER BinDir
  Package these prebuilt binaries instead of target\release (implies
  -SkipBuild). Release pipeline, stage 2: the folder signed in stage 1.

.PARAMETER PresignedBinaries
  The binaries in -BinDir are already Authenticode-signed and the folder
  holds khandaq-binaries.sha256 and its .sig (made offline by
  build-signed-release.ps1 -Stage binaries). Nothing is signed here; the
  manifest must match the binaries.

.PARAMETER AllowMissingUpdateKeys
  Test builds only: build even when crates\khandaq-update\keyselease.pub or
  content.pub has no key. Such a package can never update itself or its
  detection content, so never ship it.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\build-windows.ps1
  $env:KHANDAQ_SIGN_CERT_THUMBPRINT = '...'; .\packaging\build-windows.ps1

.NOTES
  Tools (see packaging\windows\README.md):
    Rust MSVC toolchain                      rustup (rust-toolchain.toml pins 1.99.1)
    WiX v5 (MSI)                             winget install Microsoft.DotNet.SDK.8
                                             dotnet tool install --global wix --version 5.0.2
                                             wix extension add -g WixToolset.Util.wixext/5.0.2 WixToolset.UI.wixext/5.0.2
    Inno Setup 6 (fallback)                  winget install JRSoftware.InnoSetup
    cargo-cyclonedx (SBOM) + Python 3        cargo install cargo-cyclonedx --locked
    signtool (signing, optional)             Windows SDK "Signing Tools"
#>
[CmdletBinding()]
param(
    [switch] $SkipBuild,
    [switch] $Inno,
    [switch] $AllowMissingUpdateKeys,
    [switch] $BinariesOnly,
    [string] $BinDir,
    [switch] $PresignedBinaries,
    [string] $OutDir
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }
$Win = Join-Path $PSScriptRoot 'windows'
$Bin = Join-Path $Root 'target\release'
if ($BinDir) { $Bin = (Resolve-Path $BinDir).Path; $SkipBuild = $true }
if ($PresignedBinaries -and -not $BinDir) { throw '-PresignedBinaries needs -BinDir' }
$Triple = 'x86_64-pc-windows-msvc'
$Packages = @('khandaq-agent', 'khandaq-av', 'khandaq-cli', 'khandaq-tray', 'khandaq-app')
$Exes = @('khandaq-agent.exe', 'khandaq-scan-worker.exe', 'khandaq.exe', 'khandaq-tray.exe', 'khandaq-app.exe')

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Have($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

Push-Location $Root
try {
    $Version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
    # MSI ProductVersion is major.minor.build (numbers only); drop any -pre suffix.
    $MsiVersion = ($Version -split '[-+]')[0]
    New-Item -ItemType Directory -Force $OutDir | Out-Null

    # Release builds trust only the keys in keys\release.pub (the development key is
    # for debug builds). Without one, no licence would ever work in this package.
    $licenceKeys = Get-Content 'crates\khandaq-licence\keys\release.pub' | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }
    if (-not $licenceKeys) { throw 'crates\khandaq-licence\keys\release.pub has no release licence key; make one offline first (docs\licensing.md)' }

    # Reproducibility: timestamps from the last commit, no local paths in the binaries.
    $env:SOURCE_DATE_EPOCH = (git log -1 --format=%ct).Trim()
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    # crt-static: no dependency on the VC++ redistributable (vcruntime140.dll),
    # which clean Windows Server installs do not have.
    # CARGO_ENCODED_RUSTFLAGS (0x1f-separated) because the paths may contain spaces.
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    # /PDBALTPATH: the exe names its PDB by file name only, not the build path.
    $env:CARGO_ENCODED_RUSTFLAGS = @('-C', 'target-feature=+crt-static', '-C', 'link-arg=/PDBALTPATH:%_PDB%', "--remap-path-prefix=$Root=/build", "--remap-path-prefix=$cargoHome=/cargo") -join [char]0x1f
    # Symbols for crash records (crash-*.txt) and dumps: on MSVC, strip=symbols
    # in [profile.release] would stop the linker from writing PDBs at all. The
    # exe stays free of debug info either way; the PDBs go to dist\symbols.
    $env:CARGO_PROFILE_RELEASE_STRIP = 'none'
    $env:CARGO_PROFILE_RELEASE_DEBUG = 'line-tables-only'

    if (-not $SkipBuild) {
        # Akhund Baba's licence allows shipping Bahij TheSansArabic in the installer.
        # The files stay out of git; build.rs embeds them from this folder.
        if (-not $env:KHANDAQ_LICENSED_FONTS_DIR -or -not (Test-Path $env:KHANDAQ_LICENSED_FONTS_DIR)) {
            Write-Warning 'KHANDAQ_LICENSED_FONTS_DIR is not set: Pashto and Dari will fall back to Noto Naskh Arabic. Point it at the Bahij web fonts folder for a release build.'
        }
        # khandaq-update/build.rs fails the build when an update-key file is empty.
        if ($AllowMissingUpdateKeys) {
            Write-Warning 'TEST BUILD: the update-key check is off. If a key is missing, this package can never update itself or its detection content. Do not ship it.'
            $env:KHANDAQ_RELEASE_BUILD = '0'
        } else {
            $env:KHANDAQ_RELEASE_BUILD = '1'
        }
        Step "cargo build --release ($Version)"
        $pkgArgs = $Packages | ForEach-Object { '-p', $_ }
        cargo build --release --locked --target-dir target @pkgArgs
        if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    }
    foreach ($exe in $Exes) {
        if (-not (Test-Path (Join-Path $Bin $exe))) { throw "missing $Bin\$exe" }
    }

    Step 'release check (no development licence key)'
    $python = @('python', 'py', 'python3') | Where-Object { Have $_ } | Select-Object -First 1
    if (-not $python) { throw 'Python 3 is needed for packaging\check-release.py and the SBOM' }
    & $python (Join-Path $PSScriptRoot 'check-release.py') @($Exes | ForEach-Object { Join-Path $Bin $_ })
    if ($LASTEXITCODE -ne 0) { throw 'release check failed: a binary carries the development licence key' }

    Step 'symbols -> dist\symbols'
    $Symbols = Join-Path $OutDir 'symbols'
    New-Item -ItemType Directory -Force $Symbols | Out-Null
    foreach ($exe in $Exes) {
        $pdb = Join-Path $Bin ([IO.Path]::ChangeExtension($exe, 'pdb')).Replace('-', '_')
        if (-not (Test-Path $pdb)) { $pdb = Join-Path $Bin ([IO.Path]::ChangeExtension($exe, 'pdb')) }
        if (Test-Path $pdb) { Copy-Item $pdb $Symbols -Force } else { Write-Warning "no PDB for $exe" }
    }

    if ($BinariesOnly) {
        Step "binaries -> $OutDir\bin"
        $kitBin = Join-Path $OutDir 'bin'
        New-Item -ItemType Directory -Force $kitBin | Out-Null
        foreach ($exe in $Exes) { Copy-Item (Join-Path $Bin $exe) $kitBin -Force }
        $Exes | ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 (Join-Path $kitBin $_)).Hash.ToLowerInvariant(), $_
        } | Set-Content -Encoding ascii (Join-Path $OutDir 'unsigned-binaries.sha256')
        Get-Content (Join-Path $OutDir 'unsigned-binaries.sha256')
        return
    }

    $manifest = Join-Path $Bin 'khandaq-binaries.sha256'
    $binSig = @()
    if ($PresignedBinaries) {
        # Signed offline: the manifest must still match what is packaged.
        Step 'pre-signed binaries: khandaq-binaries.sha256 matches'
        if (-not (Test-Path "$manifest.sig")) { throw "$manifest.sig is missing (build-signed-release.ps1 -Stage binaries)" }
        $want = @{}
        Get-Content $manifest | Where-Object { $_.Trim() } | ForEach-Object { $h, $n = $_ -split '\s+', 2; $want[$n.Trim()] = $h }
        foreach ($exe in $Exes) {
            $have = (Get-FileHash -Algorithm SHA256 (Join-Path $Bin $exe)).Hash.ToLowerInvariant()
            if ($want[$exe] -ne $have) { throw "$exe does not match khandaq-binaries.sha256" }
        }
        $binSig = @('-d', 'BinSig=1')
    } else {
    Step 'signing binaries'
    & (Join-Path $Win 'sign.ps1') ($Exes | ForEach-Object { Join-Path $Bin $_ })

    # The agent checks its installed programs against this at every start
    # (agent.self.integrity); signed with the release key when available.
    Step 'binary manifest (khandaq-binaries.sha256)'
    $Exes | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 (Join-Path $Bin $_)).Hash.ToLowerInvariant(), $_
    } | Set-Content -Encoding ascii $manifest
    Remove-Item "$manifest.sig" -ErrorAction SilentlyContinue
    if ($env:KHANDAQ_SUMS_KEY) {
        cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key $env:KHANDAQ_SUMS_KEY $manifest
        if ($LASTEXITCODE -ne 0) { throw 'signing the binary manifest failed' }
        $binSig = @('-d', 'BinSig=1')
    } else {
        Write-Warning 'KHANDAQ_SUMS_KEY not set: the binary manifest is unsigned (the agent reports a warning)'
    }
    }

    $useWix = (-not $Inno) -and (Have 'wix')
    if (-not $Inno -and -not $useWix) {
        Write-Warning 'WiX (wix.exe) not found; install it with:'
        Write-Warning '  winget install Microsoft.DotNet.SDK.8'
        Write-Warning '  dotnet tool install --global wix --version 5.0.2'
        Write-Warning '  wix extension add -g WixToolset.Util.wixext/5.0.2 WixToolset.UI.wixext/5.0.2'
        Write-Warning 'Falling back to Inno Setup.'
    }

    if ($useWix) {
        $Installer = Join-Path $OutDir "AlKhandaq-$Version-x64.msi"
        Step "wix build -> $Installer"
        wix build -arch x64 -ext WixToolset.Util.wixext -ext WixToolset.UI.wixext `
            -d "Version=$MsiVersion" -d "BinDir=$Bin" -d "RepoRoot=$Root" @binSig `
            -culture en-US -o $Installer (Join-Path $Win 'Product.wxs') (Join-Path $Win 'UI.wxs')
        if ($LASTEXITCODE -ne 0) { throw 'wix build failed' }
        Remove-Item (Join-Path $OutDir "AlKhandaq-$Version-x64.wixpdb") -ErrorAction SilentlyContinue

        # ICE validation (needs the Windows Installer validation module from the
        # Windows SDK; wix reports when it cannot find it).
        Step 'wix msi validate (ICE checks)'
        # ICE38/43/57/69 assume a shortcut in the Start menu is per-user. Ours is in
        # the all-users Start menu and deliberately not advertised (Windows will not
        # run an advertised shortcut as administrator), with an HKLM key path.
        wix msi validate -sice ICE38 -sice ICE43 -sice ICE57 -sice ICE69 $Installer
        if ($LASTEXITCODE -ne 0) { Write-Warning 'ICE validation reported problems (see above).' }
    } else {
        $iscc = @((Get-Command iscc.exe -ErrorAction SilentlyContinue).Source,
                  "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
        if (-not $iscc) { throw 'Neither WiX nor Inno Setup is installed. Install one (see the .NOTES of this script) and rerun with -SkipBuild.' }
        $Installer = Join-Path $OutDir "AlKhandaq-$Version-x64-setup.exe"
        Step "iscc -> $Installer"
        & $iscc "/DVersion=$Version" "/DBinDir=$Bin" "/O$OutDir" (Join-Path $Win 'AlKhandaq.iss')
        if ($LASTEXITCODE -ne 0) { throw 'iscc failed' }
    }

    Step 'signing installer'
    & (Join-Path $Win 'sign.ps1') $Installer

    Step 'SBOM (CycloneDX)'
    $sbom = Join-Path $OutDir "AlKhandaq-$Version-windows-x64.cdx.json"
    if (Have 'cargo-cyclonedx') {
        & $python (Join-Path $PSScriptRoot 'sbom.py') --target $Triple --version $Version --out $sbom @Packages
        if ($LASTEXITCODE -ne 0) { throw 'SBOM generation failed' }
    } else {
        Write-Warning 'cargo-cyclonedx or Python not found, no SBOM written. Install: cargo install cargo-cyclonedx --locked'
        $sbom = $null
    }

    Step 'Group Policy template (ADMX/ADML)'
    $admx = Join-Path $OutDir "AlKhandaq-$Version-admx.zip"
    Compress-Archive -Force -Path (Join-Path $Win 'admx\AlKhandaq.admx'), (Join-Path $Win 'admx\en-US'), (Join-Path $Win 'admx\fa-AF'), (Join-Path $Win 'admx\ps-AF') -DestinationPath $admx

    Step 'SHA256SUMS'
    $sums = Join-Path $OutDir 'SHA256SUMS-windows.txt'
    @($Installer, $sbom, $admx) | Where-Object { $_ } | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 $_).Hash.ToLowerInvariant(), (Split-Path -Leaf $_)
    } | Set-Content -Encoding ascii $sums
    Get-Content $sums
    if ($env:KHANDAQ_SUMS_KEY) {
        Step 'signing SHA256SUMS (Ed25519)'
        cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key $env:KHANDAQ_SUMS_KEY $sums
        if ($LASTEXITCODE -ne 0) { throw 'signing SHA256SUMS failed' }
    } else {
        Write-Warning 'KHANDAQ_SUMS_KEY not set: SHA256SUMS-windows.txt is not signed (docs\release-signing.md)'
    }
    Get-Item $Installer | Select-Object Name, @{ n = 'MiB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
} finally {
    Pop-Location
}
