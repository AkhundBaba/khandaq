<#
.SYNOPSIS
  Install and uninstall cleanliness test for the Al-Khandaq MSI. CI ONLY
  (.github/workflows/ci.yml, job windows-install): it installs and removes
  the real service, so it refuses to run anywhere else.

.DESCRIPTION
  1. Records every service, scheduled task, firewall rule, registry key,
     Run value, PATH entry and folder named like the product.
  2. msiexec /i: the Khandaq service must run and the agent must answer.
  3. msiexec /x (default): the service, programs, Run value, shortcut, PATH
     entry, Add/Remove Programs entry and event log source go; data,
     agent.toml and the InstallId key stay (docs/admin-guide.md 19.1).
  4. Install again, then msiexec /x PURGE_DATA=1: nothing new may remain but
     the documented ledgers, HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Licence
     and HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Updates (and their parent key).

.EXAMPLE
  packaging\windows\test-uninstall.ps1 -Msi dist\AlKhandaq-1.0.0-x64.msi
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $Msi)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only: this test installs and removes the Al-Khandaq service.' }
if (Get-Service -Name Khandaq -ErrorAction SilentlyContinue) { throw 'The Khandaq service already exists; this test only runs on a clean machine.' }
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as an administrator.' }

$Msi = (Resolve-Path $Msi).Path
$Logs = Join-Path ([IO.Path]::GetTempPath()) 'kq-uninstall-test'
New-Item -ItemType Directory -Force $Logs | Out-Null
$Install = Join-Path $env:ProgramFiles 'Al-Khandaq'
$Data = Join-Path $env:ProgramData 'Al-Khandaq'
$script:Failed = $false
function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Fail($m) { Write-Host "FAIL: $m" -ForegroundColor Red; $script:Failed = $true }

$Pattern = 'khandaq'
$RegRoots = @(
    'HKLM:\SOFTWARE\Akhund Baba',
    'HKLM:\SOFTWARE\Classes\alkhandaq',
    'HKLM:\SOFTWARE\Classes\AppUserModelId\org.alkhandaq.app',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Al-Khandaq',
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Al-Khandaq',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Khandaq',
    'HKCU:\Software\Classes\AppUserModelId\org.alkhandaq.app',
    'HKCU:\Software\Classes\alkhandaq'
)
$RunKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
$FileRoots = @($env:ProgramFiles, $env:ProgramData, (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'), $env:LOCALAPPDATA, $env:APPDATA)

# Everything named like the product, as sorted "kind: name" lines.
function Snapshot {
    $out = [Collections.Generic.List[string]]::new()
    Get-Service | Where-Object { $_.Name -match $Pattern -or $_.DisplayName -match $Pattern } | ForEach-Object { $out.Add("service: $($_.Name)") }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { "$($_.TaskPath)$($_.TaskName)" -match $Pattern } |
        ForEach-Object { $out.Add("task: $($_.TaskPath)$($_.TaskName)") }
    Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DisplayName) $($_.Group)" -match $Pattern } |
        ForEach-Object { $out.Add("firewall: $($_.Name) ($($_.DisplayName))") }
    foreach ($root in $RegRoots) {
        if (Test-Path $root) {
            $out.Add("registry: $root")
            Get-ChildItem $root -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $out.Add("registry: $($_.Name)") }
        }
    }
    # Any other top-level key named like the product.
    foreach ($base in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\Software') {
        Get-ChildItem $base -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match $Pattern -and $_.PSChildName -ne 'Akhund Baba' } |
            ForEach-Object { $out.Add("registry: $($_.Name)") }
    }
    foreach ($run in $RunKeys) {
        $values = Get-ItemProperty $run -ErrorAction SilentlyContinue
        if ($values) {
            $values.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and ("$($_.Name) $($_.Value)" -match $Pattern) } |
                ForEach-Object { $out.Add("run: $run\$($_.Name)") }
        }
    }
    [Environment]::GetEnvironmentVariable('PATH', 'Machine') -split ';' | Where-Object { $_ -match 'Al-Khandaq|khandaq' } | ForEach-Object { $out.Add("path: $_") }
    foreach ($root in $FileRoots) {
        if ($root -and (Test-Path $root)) {
            Get-ChildItem $root -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'khandaq' } | ForEach-Object { $out.Add("file: $($_.FullName)") }
        }
    }
    $out | Sort-Object -Unique
}

function Added($before, $after) { @($after | Where-Object { $before -notcontains $_ }) }

function Msiexec([string[]] $arguments, [string] $log) {
    $p = Start-Process msiexec.exe -ArgumentList ($arguments + @('/qn', '/norestart', '/l*v', "`"$log`"")) -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) {
        Get-Content $log -Tail 60 -ErrorAction SilentlyContinue
        throw "msiexec $($arguments -join ' ') failed with exit code $($p.ExitCode)"
    }
}

function InstallAndCheck([string] $log) {
    Step "msiexec /i $(Split-Path -Leaf $Msi)"
    Msiexec @('/i', "`"$Msi`"") $log
    $svc = Get-Service -Name Khandaq -ErrorAction SilentlyContinue
    if (-not $svc) { Fail 'the Khandaq service is missing after install'; return }
    if ($svc.StartType -ne 'Automatic') { Fail "the service starts $($svc.StartType), not Automatic" }
    $cli = Join-Path $Install 'bin\khandaq.exe'
    $deadline = (Get-Date).AddMinutes(3)
    do {
        Start-Sleep 5
        & $cli status --json > (Join-Path $Logs 'status.json') 2>$null
    } until ($LASTEXITCODE -eq 0 -or (Get-Date) -gt $deadline)
    if ($LASTEXITCODE -ne 0) { Fail 'the agent did not answer khandaq status within 3 minutes' }
    if ((Get-Service -Name Khandaq).Status -ne 'Running') { Fail 'the Khandaq service is not running' }
}

Step 'before: what is named like the product'
$before = Snapshot
$before | ForEach-Object { "    $_" }

InstallAndCheck (Join-Path $Logs 'install-1.log')
$installed = Snapshot
Step 'installed:'
Added $before $installed | ForEach-Object { "    $_" }

Step 'msiexec /x (default): programs go, data and settings stay'
Msiexec @('/x', "`"$Msi`"") (Join-Path $Logs 'uninstall-1.log')
$kept = Snapshot
foreach ($line in Added $before $kept) {
    switch -Regex ($line) {
        '^(service|task|firewall|run|path): ' { Fail "left after uninstall: $line" }
        'Uninstall\\Al-Khandaq|Classes\\alkhandaq|AppUserModelId|EventLog\\Al-Khandaq|Services\\Khandaq' { Fail "left after uninstall: $line" }
        'Start Menu' { Fail "left after uninstall: $line" }
    }
}
if (-not (Test-Path $Data)) { Fail "$Data was deleted by a default uninstall" }
if (-not (Test-Path (Join-Path $Install 'agent.toml'))) { Fail 'agent.toml was deleted by a default uninstall' }
if (Test-Path (Join-Path $Install 'khandaq-agent.exe')) { Fail 'khandaq-agent.exe is still installed' }

InstallAndCheck (Join-Path $Logs 'install-2.log')
Step 'msiexec /x PURGE_DATA=1: only the documented ledgers remain'
Msiexec @('/x', "`"$Msi`"", 'PURGE_DATA=1') (Join-Path $Logs 'uninstall-2.log')
$after = Snapshot
# docs/admin-guide.md section 19.1: kept by design even with PURGE_DATA=1.
$allowed = '^registry: HKEY_LOCAL_MACHINE\\SOFTWARE\\Akhund Baba(\\Al-Khandaq (Licence|Updates)(\\.*)?)?$|^registry: HKLM:\\SOFTWARE\\Akhund Baba$'
$left = Added $before $after | Where-Object { $_ -notmatch $allowed }
foreach ($line in $left) { Fail "left after a purge: $line" }
Step 'documented leftovers present:'
Added $before $after | Where-Object { $_ -match $allowed } | ForEach-Object { "    $_" }

if ($script:Failed) {
    Step "FAILED (msiexec logs in $Logs)"
    exit 1
}
Step 'install, uninstall and purge are clean'
