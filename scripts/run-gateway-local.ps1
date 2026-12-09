# Windows (PowerShell) version of run-gateway-local.sh.
# Start the HTTP/3 CONNECT gateway and the bridge (config.gateway.toml) on
# this machine. Ctrl+C stops both.
#
# Usage:  .\scripts\run-gateway-local.ps1
# Then:   .\scripts\chrome.ps1 -Config config.gateway.toml https://chatgpt.com/
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

$Bin = 'target\release\quic-bridge.exe'
cargo build --release --quiet
if ($LASTEXITCODE) { throw 'cargo build failed' }
if (-not (Test-Path 'certs\origin.pem')) {
    & $Bin gen-certs --out certs --domain test.local
    if ($LASTEXITCODE) { throw 'gen-certs failed' }
}

# Shared secret between bridge and gateway; kept in a file readable only by
# the current user, never logged.
$TokenFile = 'certs\gateway-token'
if (-not $env:QUIC_BRIDGE_GATEWAY_TOKEN) {
    if (-not (Test-Path $TokenFile) -or (Get-Item $TokenFile).Length -eq 0) {
        $bytes = New-Object byte[] 24
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes)
        $rng.Dispose()
        $hex = -join ($bytes | ForEach-Object { $_.ToString('x2') })
        Set-Content -Path $TokenFile -Value $hex -NoNewline -Encoding ascii
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        icacls $TokenFile /inheritance:r /grant:r "*${sid}:(R,W)" | Out-Null
        if ($LASTEXITCODE) { throw "could not restrict access to $TokenFile" }
    }
    $env:QUIC_BRIDGE_GATEWAY_TOKEN = (Get-Content $TokenFile -Raw).Trim()
}

# The child processes inherit QUIC_BRIDGE_GATEWAY_TOKEN from this session.
$gw = Start-Process -FilePath $Bin -NoNewWindow -PassThru -ArgumentList `
    'gateway', '--listen', '127.0.0.1:4434', '--cert', 'certs\origin.pem', '--key', 'certs\origin-key.pem'
try {
    Start-Sleep -Milliseconds 300
    Write-Host 'gateway: UDP 127.0.0.1:4434   bridge: TCP 127.0.0.1:8444'
    Write-Host 'next:    .\scripts\chrome.ps1 -Config config.gateway.toml https://chatgpt.com/'
    & $Bin run --config config.gateway.toml
}
finally {
    if (-not $gw.HasExited) { Stop-Process -Id $gw.Id -Force }
}
