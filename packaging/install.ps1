<#
.SYNOPSIS
  [管理者] xtrace をインストール/更新する。ドライバは Driver Store 経由、サービスは Program Files に配置。
  例: .\install.ps1 [-DbPath D:\logs\proclog.db] [-EnableTestSigning]
#>
[CmdletBinding()]
param(
    [string]$DbPath,
    [switch]$EnableTestSigning
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Admin

# テスト署名モードでないとドライバをロードできない
if (-not (Test-TestSigning)) {
    if (-not $EnableTestSigning) {
        throw 'テスト署名モードが無効です。-EnableTestSigning を付けて実行し、再起動後にもう一度実行してください。'
    }
    bcdedit /set testsigning on | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set testsigning on failed (Secure Boot が有効?)' }
    Write-Host 'テスト署名モードを有効にしました。再起動してからもう一度 install.ps1 を実行してください。'
    exit 0
}

Set-TestCertTrust (Join-Path $PSScriptRoot 'XTraceTestCert.cer')

# 既存のものを止めて外す (旧バージョン・sc create で作った開発版も含む)
Remove-LegacyProcLog
Remove-XTraceService
Remove-XTraceDriver

Install-XTraceDriver (Join-Path $PSScriptRoot 'driver\xtrace_driver.inf')
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'xtrace-svc.exe') $InstallDir -Force
Copy-Item (Join-Path $PSScriptRoot 'xtrace-viewer.exe') $InstallDir -Force
# 前の名前のビューア
Remove-Item (Join-Path $InstallDir 'xtrace-gui.exe') -ErrorAction SilentlyContinue
Register-XTraceService $DbPath

Start-Sleep -Seconds 2
Show-XTraceStatus
Write-Host "Installed. DB/log: $DataDir"
