<#
.SYNOPSIS
  [VM 内・管理者] proclog ドライバを (再) インストールして起動する。

.DESCRIPTION
  既に起動していれば停止し、.sys を C:\proclog にコピーしてから
  サービス "ProcLog" (kernel driver, demand start) を作成/更新して開始する。

.EXAMPLE
  .\vm-load.ps1 -SysPath ..\package\proclog_driver.sys
#>
[CmdletBinding()]
param(
    [string]$SysPath = (Join-Path $PSScriptRoot '..\package\proclog_driver.sys')
)

$ErrorActionPreference = 'Stop'
$serviceName = 'ProcLog'
$installDir = 'C:\proclog'
$target = Join-Path $installDir 'proclog_driver.sys'

if (-not (Test-Path $SysPath)) { throw "not found: $SysPath" }

$svc = Get-Service $serviceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    Write-Host "Stopping $serviceName ..."
    sc.exe stop $serviceName | Out-Null
    Start-Sleep -Seconds 1
}

New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item $SysPath $target -Force
$pdb = [IO.Path]::ChangeExtension($SysPath, '.pdb')
if (Test-Path $pdb) { Copy-Item $pdb (Join-Path $installDir 'proclog_driver.pdb') -Force }

if ($svc) {
    sc.exe config $serviceName binPath= $target | Out-Null
} else {
    sc.exe create $serviceName type= kernel start= demand binPath= $target DisplayName= 'ProcLog process event driver'
    if ($LASTEXITCODE -ne 0) { throw "sc create failed ($LASTEXITCODE)" }
}

sc.exe start $serviceName
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'sc start に失敗しました。577 = 署名が受け付けられていない (テスト署名モード/Secure Boot を確認)。'
    exit $LASTEXITCODE
}
Write-Host 'Started. DebugView (Capture Kernel) に [proclog] の行が出るはずです。'
