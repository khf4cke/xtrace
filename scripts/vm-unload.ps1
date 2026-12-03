<#
.SYNOPSIS
  [VM 内・管理者] proclog ドライバを停止する。-Delete でサービス登録も削除。
#>
[CmdletBinding()]
param(
    [switch]$Delete
)

$serviceName = 'ProcLog'
sc.exe stop $serviceName
if ($Delete) {
    sc.exe delete $serviceName
}
