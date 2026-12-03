<#
.SYNOPSIS
  Inno Setup のインストーラーから呼ばれる処理。ログは %TEMP%\proclog-setup.log に残る。
  終了コード: 0 成功 / 1 失敗 / 2 テスト署名モードが無効 (Check のみ)
#>
param(
    [Parameter(Mandatory)][ValidateSet('Check', 'Prepare', 'Install', 'Uninstall')][string]$Action
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
Start-Transcript -Path (Join-Path $env:TEMP 'proclog-setup.log') -Append | Out-Null
$code = 0
try {
    switch ($Action) {
        'Check' { if (-not (Test-TestSigning)) { $code = 2 } }
        # ファイルを置き換える前に、exe を掴んでいるサービスを止めて外す
        'Prepare' { Remove-ProcLogService }
        'Install' {
            Set-TestCertTrust (Join-Path $InstallDir 'ProcLogTestCert.cer')
            Remove-ProcLogService
            Remove-ProcLogDriver
            Install-ProcLogDriver (Join-Path $InstallDir 'driver\proclog_driver.inf')
            Register-ProcLogService
            Show-ProcLogStatus
        }
        'Uninstall' {
            Remove-ProcLogService
            Remove-ProcLogDriver
            Set-TestCertTrust (Join-Path $InstallDir 'ProcLogTestCert.cer') -Remove
        }
    }
} catch {
    Write-Host "ERROR: $_"
    $code = 1
}
Stop-Transcript | Out-Null
exit $code
