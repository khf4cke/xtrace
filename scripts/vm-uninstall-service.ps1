<#
.SYNOPSIS
  [VM 内・管理者] サービス ProcLogSvc を停止・削除し、ドライバ ProcLog を停止する。
  -RemoveDriver でドライバのサービス登録も削除する。DB とログ (C:\ProgramData\proclog) は残す。
#>
[CmdletBinding()]
param(
    [switch]$RemoveDriver
)

$exe = 'C:\proclog\proclog-svc.exe'
if (Get-Service ProcLogSvc -ErrorAction SilentlyContinue) {
    cmd /c "`"$exe`" uninstall 2>&1" | ForEach-Object { Write-Host $_ }
}
sc.exe stop ProcLog | Out-Null
if ($RemoveDriver) {
    Start-Sleep -Seconds 1
    sc.exe delete ProcLog
}
Get-Service ProcLog, ProcLogSvc -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
