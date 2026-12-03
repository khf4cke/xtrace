<#
.SYNOPSIS
  [管理者] proclog をインストール/更新する。ドライバは Driver Store 経由、サービスは Program Files に配置。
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

# テスト証明書を信頼済みにする (ドライバの署名検証とインストール時の確認ダイアログ回避)
$cerPath = Join-Path $PSScriptRoot 'ProcLogTestCert.cer'
$cer = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cerPath
foreach ($store in 'Root', 'TrustedPublisher') {
    if (-not (Test-Path "Cert:\LocalMachine\$store\$($cer.Thumbprint)")) {
        Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        Write-Host "Imported test certificate into LocalMachine\$store"
    }
}

# 既存のものを止めて外す (旧バージョン・sc create で作った開発版も含む)
Remove-ProcLogService
Remove-ProcLogDriver

# ドライバ: Driver Store に追加してインストール (サービス ProcLog が作られる)
$inf = Join-Path $PSScriptRoot 'driver\proclog_driver.inf'
Invoke-Native pnputil.exe /add-driver $inf /install
if (-not (Get-Service $DriverName -ErrorAction SilentlyContinue)) { throw "driver service $DriverName was not created" }

# サービス: exe を Program Files に置いて登録
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'proclog-svc.exe') $InstallDir -Force
if ($DbPath) { Invoke-Native $SvcExe install --db $DbPath } else { Invoke-Native $SvcExe install }
Invoke-Native sc.exe start $SvcName

Start-Sleep -Seconds 2
Show-ProcLogStatus
Write-Host "Installed. DB/log: $DataDir"
