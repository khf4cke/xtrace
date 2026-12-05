<#
.SYNOPSIS
  [ホスト] VM のドライバの守りを署名付きで 30 分だけ外す (入れ替え・アンインストール・手での停止の前に)。
  VM でドライバに nonce を作らせ、ホストの秘密鍵 (%USERPROFILE%\.xtrace\unlock.key) で署名して送り返す。
  例: .\scripts\unlock-vm.ps1 [-VmHost kernel-test-pc] [-Deploy] [-Lock]
    -Deploy  外した後に VM の C:\work\deploy.ps1 (サイレントインストール) を実行する
    -Lock    外さずに、すぐ守りに戻す
#>
[CmdletBinding()]
param(
    [string]$VmHost = 'kernel-test-pc',
    [switch]$Deploy,
    [switch]$Lock
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
# ssh の引数に二重引用符を入れると PowerShell 5.1 が崩すので、VM の PowerShell で単一引用符を使って呼ぶ (& は cmd 用に ^ でエスケープ)
$remoteSvc = "powershell -NoProfile -Command ^& 'C:\Program Files\xtrace\xtrace-svc.exe'"

# 署名に使うホストの xtrace-svc (リリースがあればそれ、無ければデバッグ)
$signer = 'release', 'debug' |
    ForEach-Object { Join-Path $root "target\$_\xtrace-svc.exe" } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $signer) { throw 'xtrace-svc.exe がありません (cargo build -p xtrace-svc)' }

function Invoke-Vm([string]$command) {
    # 呼び出し側が 2>&1 で受けると、PowerShell 5.1 は ssh の標準エラーを例外にするので、ここでは止めない
    $ErrorActionPreference = 'Continue'
    $out = & $ssh $VmHost $command
    if ($LASTEXITCODE -ne 0) { throw "ssh $VmHost $command failed ($LASTEXITCODE)" }
    $out
}

if ($Lock) {
    Invoke-Vm "$remoteSvc lock"
    return
}

$nonce = (Invoke-Vm "$remoteSvc challenge" | Select-Object -Last 1).Trim()
$sig = (& $signer sign-unlock $nonce | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0 -or -not $sig) { throw 'sign-unlock failed' }
Invoke-Vm "$remoteSvc unlock $($sig.Trim())"
Write-Host "Unlocked $VmHost for 30 minutes"

if ($Deploy) {
    Invoke-Vm 'powershell -ExecutionPolicy Bypass -File C:\work\deploy.ps1'
}
