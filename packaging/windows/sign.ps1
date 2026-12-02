<#
.SYNOPSIS
  Authenticode-signs Al-Khandaq binaries and installers with signtool.

.DESCRIPTION
  Signs every file given (exes first, then the MSI, in the order passed) with
  SHA-256 and an RFC 3161 timestamp, then verifies each signature.

  The certificate comes from the environment, never from arguments:

    KHANDAQ_SIGN_CERT_THUMBPRINT  SHA-1 thumbprint of a certificate in the
                                  CurrentUser\My or LocalMachine\My store
                                  (also hardware tokens and EV certificates,
                                  whose key stays on the token/HSM)
  or
    KHANDAQ_SIGN_PFX              path to a .pfx file
    KHANDAQ_SIGN_PFX_PASSWORD     its password

  Optional:
    KHANDAQ_SIGN_TIMESTAMP_URL    default http://timestamp.digicert.com
    KHANDAQ_SIGNTOOL              full path to signtool.exe (default: newest
                                  Windows SDK x64 signtool, then PATH)

  With no certificate configured it prints a warning and exits 0 without
  signing, so unsigned development builds still work. Set
  KHANDAQ_SIGN_REQUIRED=1 (release CI) to make that an error instead.

.EXAMPLE
  $env:KHANDAQ_SIGN_CERT_THUMBPRINT = '0123...'
  .\sign.ps1 target\release\khandaq-agent.exe dist\AlKhandaq-1.0.0-x64.msi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]] $Files
)

$ErrorActionPreference = 'Stop'

$thumb = $env:KHANDAQ_SIGN_CERT_THUMBPRINT
$pfx = $env:KHANDAQ_SIGN_PFX
if (-not $thumb -and -not $pfx) {
    $msg = 'No code-signing certificate configured (KHANDAQ_SIGN_CERT_THUMBPRINT or KHANDAQ_SIGN_PFX). ' +
           'Files are NOT signed: Windows SmartScreen will warn users and some EDR products may block them. ' +
           'See packaging\windows\README.md#code-signing.'
    if ($env:KHANDAQ_SIGN_REQUIRED -eq '1') { throw $msg }
    Write-Warning $msg
    exit 0
}

function Find-SignTool {
    if ($env:KHANDAQ_SIGNTOOL) { return $env:KHANDAQ_SIGNTOOL }
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $kits) {
        $found = Get-ChildItem $kits -Directory |
            Where-Object { $_.Name -match '^10\.' } |
            Sort-Object { [version]$_.Name } -Descending |
            ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if ($found) { return $found }
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw 'signtool.exe not found. Install the Windows SDK "Signing Tools" (winget install Microsoft.WindowsSDK.10.0.22621) or set KHANDAQ_SIGNTOOL.'
}

$signtool = Find-SignTool
$ts = if ($env:KHANDAQ_SIGN_TIMESTAMP_URL) { $env:KHANDAQ_SIGN_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }

$certArgs = if ($thumb) {
    @('/sha1', ($thumb -replace '\s', ''))
} else {
    if (-not (Test-Path $pfx)) { throw "KHANDAQ_SIGN_PFX points to a missing file: $pfx" }
    # signtool takes the password on its command line; that is visible to other
    # processes of the same user while it runs. Prefer a thumbprint (cert store
    # or token) on shared build machines.
    @('/f', $pfx, '/p', $env:KHANDAQ_SIGN_PFX_PASSWORD)
}

foreach ($file in $Files) {
    if (-not (Test-Path $file)) { throw "No such file: $file" }
    $desc = if ($file -like '*.msi') { 'Al-Khandaq Setup' } else { 'Al-Khandaq' }
    Write-Host "signing $file"
    & $signtool sign @certArgs /fd SHA256 /tr $ts /td SHA256 /d $desc /du 'https://akhundbaba.af' $file
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file (exit $LASTEXITCODE)" }
    & $signtool verify /pa /q $file
    if ($LASTEXITCODE -ne 0) { throw "signature on $file does not verify (exit $LASTEXITCODE)" }
}
