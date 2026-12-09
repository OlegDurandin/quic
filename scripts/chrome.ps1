# Windows (PowerShell) version of chrome.sh.
# Launch Google Chrome in an isolated profile that sends ONLY the domains
# routed in the config through quic-bridge; everything else goes DIRECT.
# Nothing is installed into the Windows certificate store; your normal
# Chrome profile is untouched. The bridge must already be running.
#
# Usage:  .\scripts\chrome.ps1 [-Config config.toml] [-ProfileDir dir] [-Chrome path] [URL...]
param(
    [string]$Config = $(if ($env:CONFIG) { $env:CONFIG } else { 'config.toml' }),
    [string]$ProfileDir = $(if ($env:PROFILE_DIR) { $env:PROFILE_DIR } else { Join-Path $env:USERPROFILE '.quic-bridge-chrome-profile' }),
    [string]$Chrome = $env:CHROME,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Urls = @()
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

$Bin = 'target\release\quic-bridge.exe'
if (-not (Test-Path $Bin)) {
    cargo build --release --quiet
    if ($LASTEXITCODE) { throw 'cargo build failed' }
}

if (-not $Chrome) {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    $Chrome = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}
if (-not $Chrome) { throw 'Chrome not found; pass -Chrome C:\path\to\chrome.exe' }

# Windows PowerShell 5.1 turns redirected stderr of a native command into
# terminating errors under 'Stop'; relax it for this one call.
$ErrorActionPreference = 'Continue'
$flags = @(& $Bin chrome-flags --config $Config 2>$null)
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -or $flags.Count -eq 0) { throw "could not build Chrome flags from $Config" }

Write-Host "Chrome profile : $ProfileDir"
foreach ($f in $flags) { Write-Host ('Flag           : ' + $f.Substring(0, [Math]::Min(110, $f.Length))) }

& $Chrome "--user-data-dir=$ProfileDir" --no-first-run --no-default-browser-check @flags @Urls
