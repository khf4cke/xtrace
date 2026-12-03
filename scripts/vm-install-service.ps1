<#
.SYNOPSIS
  [VM・管理者] ドライバとサービスを Program Files\proclog に配置し、ProcLogSvc を登録し直して開始する。
  例: .\vm-install-service.ps1 -PackageDir C:\work\package
#>
[CmdletBinding()]
param(
    [string]$PackageDir = (Join-Path $PSScriptRoot '..\package')
)

$ErrorActionPreference = 'Stop'
$installDir = Join-Path $env:ProgramFiles 'proclog'
$legacyDir = 'C:\proclog'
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

# stderr 出力をエラー扱いさせないよう cmd 経由で実行する
function Invoke-Svc([string]$exe, [string]$arguments) {
    cmd /c "`"$exe`" $arguments 2>&1" | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "proclog-svc $arguments failed ($LASTEXITCODE)" }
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

# カーネルドライバの ImagePath は空白を含んでも引用符を付けない
$sys = Join-Path $installDir 'proclog_driver.sys'
if (-not (Get-Service $drvName -ErrorAction SilentlyContinue)) {
    sc.exe create $drvName type= kernel start= demand binPath= $sys DisplayName= 'ProcLog process event driver' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc create $drvName failed ($LASTEXITCODE)" }
    Write-Host "Created driver service $drvName"
} else {
    sc.exe config $drvName binPath= $sys | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc config $drvName failed ($LASTEXITCODE)" }
}

# 設定 (exe のパスなど) を常に最新にするため登録し直す
$exe = Join-Path $installDir 'proclog-svc.exe'
if (Get-Service $svcName -ErrorAction SilentlyContinue) {
    Invoke-Svc $exe 'uninstall'
}
Invoke-Svc $exe 'install'

sc.exe start $svcName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc start $svcName failed ($LASTEXITCODE)" }
Start-Sleep -Seconds 2

if (Test-Path $legacyDir) {
    Remove-Item $legacyDir -Recurse -Force
    Write-Host "Removed legacy directory $legacyDir"
}

Get-Service $drvName, $svcName | ForEach-Object { '{0}: {1} ({2})' -f $_.Name, $_.Status, $_.StartType }
Write-Host "Installed to $installDir. Log: C:\ProgramData\proclog\proclog-svc.log"
