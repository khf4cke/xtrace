<#
.SYNOPSIS
  [VM 内・管理者で 1 回だけ実行] テスト署名ドライバを動かすための初期設定。

.DESCRIPTION
  - テスト署名モードを有効化 (Secure Boot が無効になっている必要あり)
  - DbgPrint を DebugView で見られるよう Debug Print Filter を設定
  - クラッシュ時に完全メモリダンプを残す
  - テスト証明書を Root / TrustedPublisher に登録 (-CertPath 指定時)
  実行後に再起動が必要。

.EXAMPLE
  .\vm-setup.ps1 -CertPath ..\package\ProcLogTestCert.cer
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

# 1 = 完全メモリダンプ (C:\Windows\MEMORY.DMP)
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name CrashDumpEnabled -Value 1

if ($CertPath) {
    certutil -addstore -f Root $CertPath | Out-Null
    certutil -addstore -f TrustedPublisher $CertPath | Out-Null
    Write-Host "Imported $CertPath into Root and TrustedPublisher"
}

Write-Host ''
Write-Host '完了。再起動後、デスクトップ右下に「テスト モード」と表示されることを確認してください。'
