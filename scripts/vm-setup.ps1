<#
.SYNOPSIS
  [VM・管理者・初回のみ] テスト署名モード、DbgPrint 表示、ダンプ設定、証明書登録を行う。
  例: .\vm-setup.ps1 -CertPath ..\package\ProcLogTestCert.cer (実行後に再起動)
#>
[CmdletBinding()]
param(
    [string]$CertPath
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '管理者として実行してください' }

try {
    if (Confirm-SecureBootUEFI) {
        Write-Warning 'Secure Boot が有効です。UEFI 設定で無効にしないとテスト署名モードは使えません。'
    }
} catch {
    # BIOS 起動などで判定できない場合は無視
}

bcdedit /set testsigning on
if ($LASTEXITCODE -ne 0) { throw 'bcdedit /set testsigning on failed' }

$filterKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter'
New-Item $filterKey -Force | Out-Null
New-ItemProperty $filterKey -Name DEFAULT -Value 0xf -PropertyType DWord -Force | Out-Null

# 7 = 自動メモリダンプ (カーネルメモリのみ, C:\Windows\MEMORY.DMP) + ミニダンプ。
# 完全メモリダンプ (1) は 12GB 超を書くので再起動まで 30 分～1 時間かかった。原因調査はミニダンプでほぼ足りる
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name CrashDumpEnabled -Value 7

if ($CertPath) {
    certutil -addstore -f Root $CertPath | Out-Null
    certutil -addstore -f TrustedPublisher $CertPath | Out-Null
    Write-Host "Imported $CertPath into Root and TrustedPublisher"
}

Write-Host ''
Write-Host '完了。再起動後、デスクトップ右下に「テスト モード」と表示されることを確認してください。'
