<#
.SYNOPSIS
  Makes the two kits the owner signs offline with sign-windows.sh, for a
  Windows release built on this machine and code-signed with the self-signed
  certificate (docs\release-runbook.md, "Windows release with the
  self-signed certificate").

.DESCRIPTION
  -Stage stage1
      Builds the release binaries (build-windows.ps1 -BinariesOnly) and writes
      <Work>\windows-<version>-stage1\: the unsigned programs, the public keys
      and sign-windows.sh. The owner signs it (sign-windows.sh stage1), which
      adds signed\ to the same folder.

  -Stage stage2 -Signed <the returned stage 1 kit>
      Checks the signed programs (pinned certificate, khandaq-binaries.sha256
      and its release-file signature), builds the MSI from exactly those
      programs (build-windows.ps1 -BinDir -PresignedBinaries), fetches and
      verifies the live channel and its packages, and writes
      <Work>\windows-<version>-stage2\. The owner signs it (sign-windows.sh
      stage2) and uploads the result.

  The certificate's thumbprint must be in
  crates\khandaq-update\keys\authenticode.sha256 and committed before stage 1:
  the agent is built with it.

.EXAMPLE
  .\packaging\windows\release-kit.ps1 -Stage stage1 -Work C:\rel\1.0.2
  .\packaging\windows\release-kit.ps1 -Stage stage2 -Work C:\rel\1.0.2 -Signed E:\windows-1.0.2-stage1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('stage1', 'stage2')] [string] $Stage,
    [Parameter(Mandatory = $true)] [string] $Work,
    [string] $Signed,
    [string] $Channel = 'stable',
    [string] $Base = 'https://downloads.al-khandaq.com/al-khandaq',
    [string] $Publisher = 'Akhund Baba',
    [string] $Notes,
    [switch] $SkipBuild
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Exes = @('khandaq-agent.exe', 'khandaq-scan-worker.exe', 'khandaq.exe', 'khandaq-tray.exe', 'khandaq-app.exe')

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Sha256($path) { (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant() }
function Run($exe) {
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "$exe $($args -join ' ') failed ($LASTEXITCODE)" }
}
# A text file with LF line ends and no BOM, as the bash signing script reads it.
function Copy-Lf($src, $dest) {
    $t = [IO.File]::ReadAllText($src) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($dest, $t, (New-Object Text.UTF8Encoding $false))
}
$python = @('python', 'py', 'python3') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
if (-not $python) { throw 'Python 3 not found' }
# kit.json: stage, version, commit, extra fields and every file's SHA-256.
function Write-KitJson($kit, $stage, $extra) {
    $py = Join-Path $env:TEMP "khandaq-kit-json-$PID.py"
    @'
import hashlib, json, pathlib, sys
kit, stage, version, commit, extra = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
files = {}
for p in sorted(kit.rglob("*")):
    if p.is_file() and p.name != "kit.json":
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        files[p.relative_to(kit).as_posix()] = h.hexdigest()
doc = {"os": "windows", "stage": stage, "version": version, "commit": commit, **extra, "files": files}
(kit / "kit.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
print(f"{kit}\\kit.json: {len(files)} files")
'@ | Set-Content -Encoding ascii $py
    $ej = Join-Path $env:TEMP "khandaq-kit-extra-$PID.json"
    [IO.File]::WriteAllText($ej, ($extra | ConvertTo-Json -Depth 5 -Compress), (New-Object Text.UTF8Encoding $false))
    try { Run $python $py $kit $stage $Version $Commit $ej } finally { Remove-Item $py, $ej -ErrorAction SilentlyContinue }
}

Push-Location $Root
try {
    $Version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
    $Commit = (git rev-parse HEAD).Trim()
    # Line ends alone do not count: the Tauri build rewrites its schema files with LF.
    if (git -c core.safecrlf=false diff --ignore-cr-at-eol --numstat HEAD) { throw 'the checkout has uncommitted changes: build from a commit' }
    $PinFile = Join-Path $Root 'crates\khandaq-update\keys\authenticode.sha256'
    $Pins = @(Get-Content $PinFile | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -match '^[0-9a-f]{64}$' })
    if (-not $Pins) { throw "$PinFile pins no certificate: add the thumbprint from sign-windows.sh make-cert and commit it first" }
    New-Item -ItemType Directory -Force $Work | Out-Null
    $Work = (Resolve-Path $Work).Path

    if ($Stage -eq 'stage1') {
        $kit = Join-Path $Work "windows-$Version-stage1"
        if (Test-Path $kit) { throw "$kit exists: use a new -Work folder" }
        Step "release binaries ($Version, $Commit)"
        $b = @{ BinariesOnly = $true; OutDir = (Join-Path $Work 'build') }
        if ($SkipBuild) { $b.SkipBuild = $true }
        & (Join-Path $Root 'packaging\build-windows.ps1') @b
        New-Item -ItemType Directory -Force (Join-Path $kit 'bin'), (Join-Path $kit 'keys') | Out-Null
        foreach ($exe in $Exes) { Copy-Item (Join-Path $Work "build\bin\$exe") (Join-Path $kit 'bin') }
        Copy-Lf (Join-Path $Root 'packaging\keys\release-files.pub') (Join-Path $kit 'keys\release-files.pub')
        Copy-Lf $PinFile (Join-Path $kit 'keys\authenticode.sha256')
        Copy-Lf (Join-Path $PSScriptRoot 'sign-windows.sh') (Join-Path $kit 'sign-windows.sh')
        foreach ($notice in @('LICENSE.txt', 'SOURCE.txt', 'THIRD-PARTY-NOTICES.txt')) {
            Copy-Lf (Join-Path $Root "packaging\common\$notice") (Join-Path $kit $notice)
        }
        Write-KitJson $kit 1 @{ programs = $Exes }
        Write-Host "`nStage 1 kit: $kit" -ForegroundColor Green
        return
    }

    # --- stage 2 ---------------------------------------------------------------
    if (-not $Signed) { throw '-Stage stage2 needs -Signed (the stage 1 kit the owner returned)' }
    $Signed = (Resolve-Path $Signed).Path
    $sdir = Join-Path $Signed 'signed'
    $kit = Join-Path $Work "windows-$Version-stage2"
    if (Test-Path $kit) { throw "$kit exists: delete it to make the kit again" }
    $Publish = Join-Path $Root 'target\release\khandaq-publish.exe'
    Step 'khandaq-publish (to check signatures)'
    Run cargo build --release --locked -q --target-dir (Join-Path $Root 'target') -p khandaq-publish

    Step 'the returned kit: version, signature of khandaq-binaries.sha256, the programs'
    $k1 = Get-Content (Join-Path $Signed 'kit.json') -Raw | ConvertFrom-Json
    if ($k1.version -ne $Version -or $k1.commit -ne $Commit) { throw "the returned kit is $($k1.version) at $($k1.commit), this checkout $Version at $Commit" }
    Run $Publish verify-files --keys (Join-Path $Root 'packaging\keys\release-files.pub') (Join-Path $sdir 'khandaq-binaries.sha256')
    $want = @{}
    Get-Content (Join-Path $sdir 'khandaq-binaries.sha256') | Where-Object { $_.Trim() } | ForEach-Object { $h, $n = $_ -split '\s+', 2; $want[$n.Trim()] = $h }
    if ($want.Count -ne $Exes.Count) { throw 'khandaq-binaries.sha256 does not list exactly the programs' }
    foreach ($exe in $Exes) {
        $p = Join-Path $sdir $exe
        if ($want[$exe] -ne (Sha256 $p)) { throw "$exe does not match khandaq-binaries.sha256" }
        $s = Get-AuthenticodeSignature $p
        # A self-signed certificate reports UnknownError (untrusted root); the
        # pin is what counts. HashMismatch and NotSigned never pass.
        if (-not $s.SignerCertificate -or $s.Status -notin 'Valid', 'UnknownError') { throw "$exe signature: $($s.Status) $($s.StatusMessage)" }
        $t = $s.SignerCertificate.GetCertHashString('SHA256').ToLowerInvariant()
        if ($Pins -notcontains $t) { throw "$exe is signed with certificate $t, which is not pinned" }
        Write-Host "  $exe  $($s.SignerCertificate.Subject)  $t"
    }

    Step 'the MSI from exactly the signed programs'
    $pkgs = Join-Path $Work 'packages'
    if (Test-Path $pkgs) { Remove-Item -Recurse -Force $pkgs }
    $bin = Join-Path $Work 'signed-bin'
    if (Test-Path $bin) { Remove-Item -Recurse -Force $bin }
    Copy-Item $sdir $bin -Recurse
    Remove-Item Env:KHANDAQ_SIGN_CERT_THUMBPRINT, Env:KHANDAQ_SIGN_PFX, Env:KHANDAQ_SUMS_KEY -ErrorAction SilentlyContinue
    $env:KHANDAQ_SIGN_REQUIRED = '0'
    & (Join-Path $Root 'packaging\build-windows.ps1') -BinDir $bin -PresignedBinaries -OutDir $pkgs
    $msiName = "AlKhandaq-$Version-x64.msi"
    $rel = Join-Path $kit "releases\$Version"
    New-Item -ItemType Directory -Force $rel | Out-Null
    foreach ($f in @($msiName, "AlKhandaq-$Version-windows-x64.cdx.json", "AlKhandaq-$Version-admx.zip")) {
        $p = Join-Path $pkgs $f
        if (Test-Path $p) { Copy-Item $p $rel }
        elseif ($f -like '*.cdx.json') { Write-Warning "no SBOM ($f): cargo install cargo-cyclonedx --locked, then make stage 2 again to include it" }
        else { throw "the build made no $f" }
    }

    Step "the live $Channel channel and its packages, verified (mirror.py)"
    $live = Join-Path $Work 'live-mirror'
    if (Test-Path $live) { Remove-Item -Recurse -Force $live }
    Run $python (Join-Path $Root 'crates\khandaq-publish\scripts\mirror.py') --base $Base --out $live --channel $Channel --no-content `
        --verify $Publish --keys (Join-Path $Root 'crates\khandaq-update\keys')
    $lc = Join-Path $kit "live\$Channel"
    New-Item -ItemType Directory -Force $lc, (Join-Path $kit 'live-packages') | Out-Null
    foreach ($f in 'manifest.json', 'manifest.json.sig', 'timestamp.json', 'timestamp.json.sig') { Copy-Item (Join-Path $live "$Channel\$f") $lc }
    $m = Get-Content (Join-Path $lc 'manifest.json') -Raw | ConvertFrom-Json
    if ($m.version -ne $Version) { throw "the live channel is $($m.version), this release ${Version}: extend the kit for an upgrade" }
    foreach ($a in $m.artifacts) {
        if ($a.platform -like 'windows-*') { throw "the live channel has a Windows package already: $($a.path)" }
        Copy-Item (Join-Path $live "$Channel\$($a.path)") (Join-Path $kit 'live-packages')
        Write-Host "  kept: $($a.platform) $($a.package) $($a.path)"
    }
    Write-Host "  live sequence $($m.sequence): sign stage 2 with --sequence $($m.sequence + 1) or higher"

    Step 'public keys (committed production keys) and the signing script'
    New-Item -ItemType Directory -Force (Join-Path $kit 'keys') | Out-Null
    foreach ($k in 'release', 'timestamp', 'recovery') { Copy-Lf (Join-Path $Root "crates\khandaq-update\keys\$k.pub") (Join-Path $kit "keys\$k.pub") }
    Copy-Lf (Join-Path $Root 'packaging\keys\release-files.pub') (Join-Path $kit 'keys\release-files.pub')
    Copy-Lf $PinFile (Join-Path $kit 'keys\authenticode.sha256')
    Copy-Lf (Join-Path $PSScriptRoot 'sign-windows.sh') (Join-Path $kit 'sign-windows.sh')
    if (-not $Notes) { $Notes = "Al-Khandaq $Version for macOS, Linux and Windows: stable release." }
    Write-KitJson $kit 2 @{
        channel  = $Channel
        notes    = $Notes
        packages = @(@{ platform = 'windows-x86_64'; package = 'msi'; file = $msiName; subject = $Publisher })
    }
    $size = (Get-ChildItem $kit -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
    Write-Host ("`nStage 2 kit: {0} ({1:N0} MiB)" -f $kit, $size) -ForegroundColor Green
} finally {
    Pop-Location
}
