<#
.SYNOPSIS
  [VM 内・管理者] ドライバとサービスを C:\proclog に配置し、サービス ProcLogSvc を登録/更新して開始する。

.DESCRIPTION
  1. 動いていればサービス ProcLogSvc とドライバ ProcLog を停止する (ファイルを置き換えるため)
  2. proclog_driver.sys / .pdb と proclog-svc.exe を C:\proclog にコピーする
  3. ドライバのサービス ProcLog (手動開始) がなければ作成する
  4. サービス ProcLogSvc がなければ `proclog-svc.exe install` で登録する
     (自動開始・遅延、ProcLog に依存、異常終了時は再起動)
  5. ProcLogSvc を開始する (依存関係により ProcLog ドライバも SCM が先に開始する)

.EXAMPLE
  .\vm-install-service.ps1 -PackageDir C:\work\package
#>
[CmdletBinding()]
param(
    [string]$PackageDir = (Join-Path $PSScriptRoot '..\package')
)

$ErrorActionPreference = 'Stop'
$installDir = 'C:\proclog'
$svcName = 'ProcLogSvc'
$drvName = 'ProcLog'

function Stop-AndWait([string]$name) {
    $s = Get-Service $name -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -eq 'Stopped') { return }
    Write-Host "Stopping $name ..."
    sc.exe stop $name | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ((Get-Service $name).Status -eq 'Stopped') { return }
    }
    throw "$name did not stop (state: $((Get-Service $name).Status))"
}

foreach ($f in 'proclog_driver.sys', 'proclog-svc.exe') {
    if (-not (Test-Path (Join-Path $PackageDir $f))) { throw "not found: $(Join-Path $PackageDir $f)" }
}

# サービスが先 (ドライバのハンドルを持っているため)
Stop-AndWait $svcName
Stop-AndWait $drvName

New-Item -ItemType Directory -Force $installDir | Out-Null
foreach ($f in 'proclog_driver.sys', 'proclog_driver.pdb', 'proclog-svc.exe') {
    $src = Join-Path $PackageDir $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $installDir $f) -Force }
}

if (-not (Get-Service $drvName -ErrorAction SilentlyContinue)) {
    sc.exe create $drvName type= kernel start= demand binPath= "$installDir\proclog_driver.sys" DisplayName= 'ProcLog process event driver' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create $drvName failed ($LASTEXITCODE)" }
    Write-Host "Created driver service $drvName"
} else {
    sc.exe config $drvName binPath= "$installDir\proclog_driver.sys" | Out-Null
}

$exe = Join-Path $installDir 'proclog-svc.exe'
if (-not (Get-Service $svcName -ErrorAction SilentlyContinue)) {
    # メッセージは stderr に出るので、PowerShell にエラー扱いさせないよう cmd 経由で実行する
    cmd /c "`"$exe`" install 2>&1" | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "proclog-svc install failed ($LASTEXITCODE)" }
}

sc.exe start $svcName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc start $svcName failed ($LASTEXITCODE)" }
Start-Sleep -Seconds 2
Get-Service $drvName, $svcName | Format-Table Name, Status, StartType -AutoSize
Write-Host "Log: C:\ProgramData\proclog\proclog-svc.log"
