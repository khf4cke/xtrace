<#
.SYNOPSIS
  [管理者] proclog をアンインストールする。DB とログは -RemoveData を付けたときだけ消す。
#>
[CmdletBinding()]
param(
    [switch]$RemoveData,
    [switch]$RemoveCert
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Admin

Remove-ProcLogService
Remove-ProcLogDriver
if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }

if ($RemoveData -and (Test-Path $DataDir)) {
    Remove-Item $DataDir -Recurse -Force
    Write-Host "Removed $DataDir"
}
if ($RemoveCert) {
    $cer = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $PSScriptRoot 'ProcLogTestCert.cer')
    foreach ($store in 'Root', 'TrustedPublisher') {
        Remove-Item "Cert:\LocalMachine\$store\$($cer.Thumbprint)" -ErrorAction SilentlyContinue
    }
    Write-Host 'Removed test certificate'
}
Show-ProcLogStatus
Write-Host 'Uninstalled.'
