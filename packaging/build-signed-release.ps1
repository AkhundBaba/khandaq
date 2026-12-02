<#
.SYNOPSIS
  The owner's offline signing step of a release (docs\release-runbook.md).
  CI builds everything; only this script touches the offline keys.

.DESCRIPTION
  A release is signed in two short offline sessions, because signatures nest:
  the packages carry a signed manifest of the binaries inside them, and the
  update manifest, SHA256SUMS and repositories sign the finished packages.

  -Stage binaries   (after the tag workflow "Release 1: build")
      Input  : the draft release's kit-windows-bin.zip, kit-linux-bin.zip, BUILDINFO.json
      Does   : Authenticode-signs the Windows programs, writes and signs both
               khandaq-binaries.sha256 files (release-file key)
      Output : <Out>\signed-binaries.zip -> upload to the draft release,
               then run the workflow "Release 2: package"

  -Stage publish    (after "Release 2: package")
      Input  : the draft release's unsigned MSI, .deb/.rpm, SBOMs, ADMX zip,
               install.sh, repo-unsigned.zip, release-kit.json
      Does   : Authenticode-signs the MSI; writes and signs SHA256SUMS-windows.txt
               and SHA256SUMS-linux.txt (release-file key); signs the apt and
               yum indexes (OpenPGP archive key); signs the update manifest
               (release key); writes the winget manifests from the signed MSI
      Output : <Out>\signed-release.zip -> upload to the draft release, then
               run the workflow "Release 3: publish"

  Download a stage's inputs with:
    gh release download v1.1.0 --dir C:\rel\1.1.0 --pattern '*'

  Keys never leave this machine. Code signing uses packaging\windows\sign.ps1
  (KHANDAQ_SIGN_CERT_THUMBPRINT or KHANDAQ_SIGN_PFX, see that script).

.PARAMETER Stage
  binaries or publish.

.PARAMETER Kit
  The folder holding the draft release's assets for this stage.

.PARAMETER Out
  An empty or new folder for the results.

.PARAMETER FilesKey
  The release-file key (KQS1 file; signs SHA256SUMS and khandaq-binaries.sha256).

.PARAMETER ReleaseKey
  -Stage publish: the release update key(s); two while rotating.

.PARAMETER RepoKey
  -Stage publish: the OpenPGP archive key (id, fingerprint or e-mail) in
  GNUPGHOME. Without it the apt/yum repositories are not signed and not published.

.PARAMETER Channel, Sequence, Rollout, MinVersion, Notes, NotesUrl, Security
  -Stage publish: as for `khandaq-publish release`. Sequence must be above the
  channel's last one (see the current manifest.json).

.PARAMETER Previous
  -Stage publish: the previous release's signed packages for rollback, as
  PLATFORM:PACKAGE:VERSION:FILE (khandaq-publish release --previous).

.PARAMETER Publish
  khandaq-publish.exe (default: on PATH, else the shared or local target).

.PARAMETER DryRun
  Allow a missing code-signing certificate (unsigned MSI/EXE, with a
  warning) and mark the outputs as a dry run. Never publish a dry run.

.EXAMPLE
  .\packaging\build-signed-release.ps1 -Stage binaries -Kit C:\rel\1.1.0\kit -Out C:\rel\1.1.0\signed1 `
      -FilesKey E:\keys\release-files.key

.EXAMPLE
  .\packaging\build-signed-release.ps1 -Stage publish -Kit C:\rel\1.1.0\pkg -Out C:\rel\1.1.0\signed2 `
      -FilesKey E:\keys\release-files.key -ReleaseKey E:\keys\update-release.key -RepoKey archive@akhundbaba.af `
      -Channel stable -Sequence 43 -Rollout 10 -MinVersion 1.0.0 -Notes "Faster scans" `
      -Previous 'windows-x86_64:msi:1.0.0:C:\rel\1.0.0\AlKhandaq-1.0.0-x64.msi'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('binaries', 'publish')] [string] $Stage,
    [Parameter(Mandatory = $true)] [string] $Kit,
    [Parameter(Mandatory = $true)] [string] $Out,
    [Parameter(Mandatory = $true)] [string] $FilesKey,
    [string[]] $ReleaseKey,
    [string] $RepoKey,
    [string] $Channel = 'stable',
    [uint64] $Sequence,
    [ValidateRange(0, 100)] [int] $Rollout = 100,
    [string] $MinVersion,
    [string] $Notes,
    [string] $NotesUrl,
    [switch] $Security,
    [string[]] $Previous = @(),
    [string] $Publisher = 'Akhund Baba',
    [string] $Publish,
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Exes = @('khandaq-agent.exe', 'khandaq-scan-worker.exe', 'khandaq.exe', 'khandaq-tray.exe', 'khandaq-app.exe')
$LinuxBins = @('khandaq-agent', 'khandaq', 'khandaq-tray', 'khandaq-scan-worker')

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Sha256($path) { (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant() }
# Zip with '/' separators: Windows PowerShell's Compress-Archive writes '\',
# which unzip on the Linux CI runners reports as an error.
function New-Zip($dir, $zip) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $base = (Resolve-Path $dir).Path.TrimEnd('\') + '\'
    $z = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        Get-ChildItem $dir -Recurse -File | Sort-Object FullName | ForEach-Object {
            $name = $_.FullName.Substring($base.Length).Replace('\', '/')
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, $_.FullName, $name)
        }
    } finally { $z.Dispose() }
}
function Run($exe) {
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "$exe $($args -join ' ') failed ($LASTEXITCODE)" }
}

if (-not $Publish) {
    $cands = @((Get-Command khandaq-publish -ErrorAction SilentlyContinue).Source,
               $(if ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR 'release\khandaq-publish.exe' }),
               (Join-Path $Root 'target\release\khandaq-publish.exe')) | Where-Object { $_ -and (Test-Path $_) }
    $Publish = $cands | Select-Object -First 1
    if (-not $Publish) { throw 'khandaq-publish not found: cargo build --release -p khandaq-publish, or pass -Publish' }
}
if (-not (Test-Path $FilesKey)) { throw "-FilesKey $FilesKey does not exist" }
$Kit = (Resolve-Path $Kit).Path
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
if (Get-ChildItem $Out -Force | Select-Object -First 1) { throw "$Out is not empty" }

if ($DryRun) {
    Write-Warning 'DRY RUN: a missing code-signing certificate only warns. Never publish these files.'
    $env:KHANDAQ_SIGN_REQUIRED = '0'
} else {
    $env:KHANDAQ_SIGN_REQUIRED = '1'
}
$info = Get-Content (Join-Path $Kit 'BUILDINFO.json') -Raw | ConvertFrom-Json
$Version = $info.version
Write-Host "Al-Khandaq $Version, commit $($info.commit), built $($info.built_at) by $($info.run_url)"

if ($Stage -eq 'binaries') {
    $work = Join-Path $Out 'signed'
    $win = Join-Path $work 'windows'
    $lin = Join-Path $work 'linux'
    New-Item -ItemType Directory -Force $win, $lin | Out-Null

    Step 'unpack and check the kit against BUILDINFO.json'
    Expand-Archive (Join-Path $Kit 'kit-windows-bin.zip') $win
    $linTmp = Join-Path $Out 'linux-bin'
    Expand-Archive (Join-Path $Kit 'kit-linux-bin.zip') $linTmp
    foreach ($p in $info.windows.PSObject.Properties) {
        if ((Sha256 (Join-Path $win $p.Name)) -ne $p.Value) { throw "windows\$($p.Name) differs from BUILDINFO.json" }
    }
    foreach ($p in $info.linux.PSObject.Properties) {
        if ((Sha256 (Join-Path $linTmp $p.Name)) -ne $p.Value) { throw "linux/$($p.Name) differs from BUILDINFO.json" }
    }
    foreach ($exe in $Exes) { if (-not (Test-Path (Join-Path $win $exe))) { throw "kit has no $exe" } }

    Step 'Authenticode: Windows programs'
    & (Join-Path $PSScriptRoot 'windows\sign.ps1') ($Exes | ForEach-Object { Join-Path $win $_ })
    if ($LASTEXITCODE) { throw 'code signing failed' }

    Step 'khandaq-binaries.sha256 (Windows, after code signing) and its signature'
    $wm = Join-Path $win 'khandaq-binaries.sha256'
    # Same file build-windows.ps1 writes: the agent checks its programs against it.
    $Exes | ForEach-Object { '{0}  {1}' -f (Sha256 (Join-Path $win $_)), $_ } | Set-Content -Encoding ascii $wm
    Run $Publish sign-files --key $FilesKey $wm

    Step 'khandaq-binaries.sha256 (Linux) and its signature'
    $lm = Join-Path $lin 'khandaq-binaries.sha256'
    $want = ($LinuxBins | ForEach-Object { '{0}  {1}' -f (Sha256 (Join-Path $linTmp $_)), $_ }) -join "`n"
    $have = ((Get-Content (Join-Path $linTmp 'khandaq-binaries.sha256')) -join "`n").Trim()
    if ($want -ne $have) { throw 'the Linux kit''s khandaq-binaries.sha256 does not match its binaries' }
    # LF line ends: the packaged copy is compared byte for byte on Linux.
    [IO.File]::WriteAllText($lm, $want + "`n", [Text.Encoding]::ASCII)
    Run $Publish sign-files --key $FilesKey $lm
    Remove-Item -Recurse -Force $linTmp

    $zip = Join-Path $Out 'signed-binaries.zip'
    New-Zip $work $zip
    Write-Host ''
    Write-Host "Done: $zip" -ForegroundColor Green
    Write-Host 'Next (online machine):'
    Write-Host "  gh release upload v$Version `"$zip`" --clobber"
    Write-Host "  gh workflow run release-package.yml -f tag=v$Version"
    return
}

# --- publish ------------------------------------------------------------------
if (-not $ReleaseKey) { throw '-Stage publish needs -ReleaseKey' }
if (-not $Sequence) { throw '-Stage publish needs -Sequence (above the channel''s current one)' }
$kitInfo = Get-Content (Join-Path $Kit 'release-kit.json') -Raw | ConvertFrom-Json
if ($kitInfo.version -ne $Version) { throw "release-kit.json is for $($kitInfo.version), BUILDINFO.json for $Version" }

Step 'check the packages against release-kit.json'
foreach ($f in $kitInfo.files) {
    $p = Join-Path $Kit $f.name
    if (-not (Test-Path $p)) { throw "missing $($f.name)" }
    if ((Sha256 $p) -ne $f.sha256) { throw "$($f.name) differs from release-kit.json" }
}
$dl = Join-Path $Out 'releases'
$dl = Join-Path $dl $Version
New-Item -ItemType Directory -Force $dl | Out-Null
foreach ($f in $kitInfo.files) { Copy-Item (Join-Path $Kit $f.name) $dl }
$msi = Join-Path $dl "AlKhandaq-$Version-x64.msi"
if (-not (Test-Path $msi)) { throw "kit has no AlKhandaq-$Version-x64.msi" }

Step 'Authenticode: the MSI'
& (Join-Path $PSScriptRoot 'windows\sign.ps1') $msi
if ($LASTEXITCODE) { throw 'code signing failed' }
$signer = (Get-AuthenticodeSignature $msi)
if ($signer.Status -eq 'Valid') {
    $thumb = $signer.SignerCertificate.GetCertHashString('SHA256').ToLowerInvariant()
    $pinned = Get-Content (Join-Path $Root 'crates\khandaq-update\keys\authenticode.sha256') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' }
    if ($pinned -notcontains $thumb) {
        if ($DryRun) { Write-Warning "certificate $thumb is not in keys\authenticode.sha256" }
        else { throw "the signing certificate ($thumb) is not pinned in crates\khandaq-update\keys\authenticode.sha256: agents would refuse this MSI" }
    }
} elseif (-not $DryRun) {
    throw "the MSI signature is $($signer.Status)"
}

Step 'SHA256SUMS (Windows, Linux) and their signatures'
$groups = @{
    'SHA256SUMS-windows.txt' = @($kitInfo.files | Where-Object { $_.os -eq 'windows' } | ForEach-Object { $_.name })
    'SHA256SUMS-linux.txt'   = @($kitInfo.files | Where-Object { $_.os -eq 'linux' } | ForEach-Object { $_.name })
}
foreach ($g in $groups.GetEnumerator()) {
    $sums = Join-Path $dl $g.Key
    $text = ($g.Value | Sort-Object | ForEach-Object { '{0}  {1}' -f (Sha256 (Join-Path $dl $_)), $_ }) -join "`n"
    [IO.File]::WriteAllText($sums, $text + "`n", [Text.Encoding]::ASCII)
    Run $Publish sign-files --key $FilesKey $sums
}

Step 'apt and yum repositories'
$repo = Join-Path $Out 'repo'
Expand-Archive (Join-Path $Kit 'repo-unsigned.zip') $repo
if ($RepoKey) {
    $gpg = @((Get-Command gpg -ErrorAction SilentlyContinue).Source, "$env:ProgramFiles\Git\usr\bin\gpg.exe", "${env:ProgramFiles(x86)}\GnuPG\bin\gpg.exe") |
        Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $gpg) { throw 'gpg not found (Git for Windows or Gpg4win)' }
    $g = @('--batch', '--yes', '--local-user', $RepoKey, '--digest-algo', 'SHA512')
    Get-ChildItem $repo -Recurse -Filter Release | Where-Object { $_.Directory.Parent.Name -eq 'dists' } | ForEach-Object {
        Run $gpg @g --clearsign -o (Join-Path $_.DirectoryName 'InRelease') $_.FullName
        Run $gpg @g --armor --detach-sign -o "$($_.FullName).gpg" $_.FullName
    }
    Get-ChildItem $repo -Recurse -Filter repomd.xml | ForEach-Object { Run $gpg @g --armor --detach-sign -o "$($_.FullName).asc" $_.FullName }
    $keys = Join-Path $repo 'keys'
    New-Item -ItemType Directory -Force $keys | Out-Null
    Run $gpg --batch --yes --armor --output (Join-Path $keys 'khandaq-archive-keyring.asc') --export $RepoKey
    Run $gpg --batch --yes --output (Join-Path $keys 'khandaq-archive-keyring.gpg') --export $RepoKey
} else {
    Write-Warning 'no -RepoKey: the apt and yum repositories are not signed and will not be published'
    Remove-Item -Recurse -Force $repo
}

Step "update manifest ($Channel, sequence $Sequence, rollout $Rollout %)"
$pkgs = @("windows-x86_64:msi:${msi}:$Publisher")
$deb = Get-ChildItem $dl -Filter "khandaq_*_amd64.deb" | Select-Object -First 1
$rpm = Get-ChildItem $dl -Filter "khandaq-$Version-*.x86_64.rpm" | Select-Object -First 1
if ($deb) { $pkgs += "linux-x86_64:deb:$($deb.FullName)" }
if ($rpm) { $pkgs += "linux-x86_64:rpm:$($rpm.FullName)" }
$a = @('release', '--channel', $Channel, '--sequence', $Sequence, '--version', $Version, '--rollout', $Rollout, '--out', (Join-Path $Out 'channel'))
foreach ($k in $ReleaseKey) { $a += @('--key', $k) }
foreach ($p in $pkgs) { $a += @('--package', $p) }
foreach ($p in $Previous) { $a += @('--previous', $p) }
if ($MinVersion) { $a += @('--min-version', $MinVersion) }
if ($Notes) { $a += @('--notes', $Notes) }
if ($NotesUrl) { $a += @('--notes-url', $NotesUrl) }
if ($Security) { $a += '--security' }
Run $Publish @a

Step 'winget manifests (from the signed MSI)'
$productCode = $null
try {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($msi, 0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='ProductCode'"))
    [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    if ($rec) { $productCode = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, 1) }
    [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
} catch { Write-Warning "could not read the MSI ProductCode: $_" }
$python = @('python', 'py', 'python3') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
$wa = @((Join-Path $PSScriptRoot 'winget\winget.py'), '--version', $Version, '--msi', $msi, '--out', (Join-Path $Out 'winget'), '--date', (Get-Date -Format 'yyyy-MM-dd'))
if ($productCode) { $wa += @('--product-code', $productCode) }
if ($NotesUrl) { $wa += @('--release-notes-url', $NotesUrl) }
Run $python @wa

Step 'signed-release.zip'
$bundle = Join-Path $Out 'bundle'
New-Item -ItemType Directory -Force $bundle | Out-Null
# Only what this step made or changed; CI already has the rest.
$rel = Join-Path $bundle "releases\$Version"
New-Item -ItemType Directory -Force $rel | Out-Null
Copy-Item $msi, (Join-Path $dl 'SHA256SUMS-*.txt*') $rel
Copy-Item (Join-Path $Out 'channel') (Join-Path $bundle 'channel') -Recurse
Get-ChildItem (Join-Path $bundle 'channel') -Recurse -File | Where-Object { $_.Name -notlike 'manifest.json*' } | Remove-Item
Copy-Item (Join-Path $Out 'winget') (Join-Path $bundle 'winget') -Recurse
if (Test-Path $repo) {
    $rb = Join-Path $bundle 'repo'
    Get-ChildItem $repo -Recurse -File | Where-Object { $_.Name -in 'InRelease', 'Release.gpg', 'repomd.xml.asc' -or $_.Directory.Name -eq 'keys' } | ForEach-Object {
        $relPath = $_.FullName.Substring($repo.Length + 1)
        $dest = Join-Path $rb $relPath
        New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
        Copy-Item $_.FullName $dest
    }
}
[ordered]@{ version = $Version; channel = $Channel; sequence = $Sequence; rollout = $Rollout; dry_run = [bool]$DryRun
            signed_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); repo_signed = [bool]$RepoKey } |
    ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $bundle 'signed.json')
$zip = Join-Path $Out 'signed-release.zip'
New-Zip $bundle $zip
Write-Host ''
Write-Host "Done: $zip" -ForegroundColor Green
Write-Host 'Next (online machine):'
Write-Host "  gh release upload v$Version `"$zip`" --clobber"
Write-Host "  gh workflow run release-publish.yml -f tag=v$Version -f channel=$Channel"
