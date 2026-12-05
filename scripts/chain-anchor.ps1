<#
.SYNOPSIS
  [ホスト] VM の各ハッシュチェーンの先頭 (最新の id とハッシュ) を控える・控えと照合する。
  DB を丸ごと古いものに戻す・末尾を消す・書き換えてチェーンを計算し直すことは VM の中だけでは見つけられないので、
  先頭を VM の外 (%USERPROFILE%\.xtrace\anchors\<VmHost>.txt) に控えておき、後で今の DB と照らし合わせる。
  例: .\scripts\chain-anchor.ps1 [-VmHost kernel-test-pc]   控えを足す (定期的に実行する)
      .\scripts\chain-anchor.ps1 -Check                     VM で xtrace-svc --verify --anchors を実行する
      .\scripts\chain-anchor.ps1 -Register [-IntervalMinutes 60]  ホストのタスクスケジューラに定期実行を登録する
      .\scripts\chain-anchor.ps1 -Unregister                登録を消す
  定期実行はログオン中だけ動く (パスワードを保存しない。ssh の鍵がユーザーのフォルダにあるため今のユーザーで動かす)。
  失敗は %USERPROFILE%\.xtrace\anchors\<VmHost>.err.txt に残す (VM が止まっている時など)
#>
[CmdletBinding()]
param(
    [string]$VmHost = 'kernel-test-pc',
    [switch]$Check,
    [switch]$Register,
    [switch]$Unregister,
    [ValidateRange(5, 1440)]
    [int]$IntervalMinutes = 60
)

$ErrorActionPreference = 'Stop'
$taskName = "xtrace chain anchor ($VmHost)"

if ($Unregister) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "unregistered '$taskName'"
    return
}
if ($Register) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument (
        "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" -VmHost $VmHost")
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries -AllowStartIfOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'xtrace: VM のハッシュチェーンの先頭をホストに控える (scripts\chain-anchor.ps1)' -Force | Out-Null
    Write-Host "registered '$taskName' (every $IntervalMinutes minutes while logged on)"
    return
}
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$scp = Join-Path $env:SystemRoot 'System32\OpenSSH\scp.exe'
# 二重引用符は PowerShell 5.1 が崩すので単一引用符で呼ぶ (& は cmd 用に ^ でエスケープ)。終了コードを返させる
$remoteSvc = "powershell -NoProfile -Command ^& 'C:\Program Files\xtrace\xtrace-svc.exe'"
$dir = Join-Path $env:USERPROFILE '.xtrace\anchors'
$file = Join-Path $dir "$VmHost.txt"

if ($Check) {
    if (-not (Test-Path $file)) { throw "控えがありません: $file (先に引数なしで実行する)" }
    & $scp -q $file "${VmHost}:C:/work/anchors.txt"
    if ($LASTEXITCODE -ne 0) { throw "scp failed ($LASTEXITCODE)" }
    $ErrorActionPreference = 'Continue'
    & $ssh $VmHost "$remoteSvc --verify --anchors C:\work\anchors.txt; exit `$LASTEXITCODE"
    $code = $LASTEXITCODE
    if ($code -eq 0) { Write-Host 'すべてのチェーンが控えと一致した' } else { Write-Host "食い違いがある (終了コード $code)" }
    exit $code
}

# ssh の標準エラーで止まらないように
$ErrorActionPreference = 'Continue'
$out = & $ssh $VmHost "$remoteSvc --chain-heads; exit `$LASTEXITCODE"
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
$heads = @($out | Where-Object { $_ -like 'HEAD *' })
New-Item -ItemType Directory -Force $dir | Out-Null
if ($code -ne 0 -or $heads.Count -eq 0) {
    # 定期実行では画面が無いので、失敗をファイルに残す
    Add-Content -Path (Join-Path $dir "$VmHost.err.txt") -Encoding UTF8 -Value "$(Get-Date -Format o) xtrace-svc --chain-heads failed ($code)"
    throw "xtrace-svc --chain-heads failed ($code)"
}
Add-Content -Path $file -Encoding ASCII -Value (@("# $(Get-Date -Format o)") + $heads)
Write-Host "recorded $($heads.Count) chain heads to $file"
