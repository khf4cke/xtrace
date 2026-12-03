<#
.SYNOPSIS
  [VM・管理者] ProcLogSvc を削除しドライバを止める。-RemoveDriver でドライバ登録と配置先も削除。
#>
[CmdletBinding()]
param(
    [switch]$RemoveDriver
)

$installDir = Join-Path $env:ProgramFiles 'proclog'
$exe = Join-Path $installDir 'proclog-svc.exe'
if (Get-Service ProcLogSvc -ErrorAction SilentlyContinue) {
    if (Test-Path $exe) {
        cmd /c "`"$exe`" uninstall 2>&1" | ForEach-Object { Write-Host $_ }
    } else {
        sc.exe stop ProcLogSvc | Out-Null
        Start-Sleep -Seconds 2
        sc.exe delete ProcLogSvc
    }
}
sc.exe stop ProcLog | Out-Null
if ($RemoveDriver) {
    Start-Sleep -Seconds 1
    sc.exe delete ProcLog
    Remove-Item $installDir -Recurse -Force -ErrorAction SilentlyContinue
}
Get-Service ProcLog, ProcLogSvc -ErrorAction SilentlyContinue |
    ForEach-Object { '{0}: {1} ({2})' -f $_.Name, $_.Status, $_.StartType }
