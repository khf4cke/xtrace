<#
.SYNOPSIS
  proclog ドライバをビルドし、テスト署名した .sys を target\<profile>\package に出力する。

.DESCRIPTION
  cargo-make のパッケージングフローの代わりに使う簡易版。
  sc create で直接ロードする前提なので INF/CAT は作らない。
  初回はテスト用コード署名証明書 (CN=ProcLog Test Cert) を CurrentUser\My に作成する。

.EXAMPLE
  .\scripts\build-driver.ps1            # debug
  .\scripts\build-driver.ps1 -Release   # release
#>
[CmdletBinding()]
param(
    [switch]$Release
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$profileName = if ($Release) { 'release' } else { 'debug' }
$certSubject = 'CN=ProcLog Test Cert'

# ---- 1. ビルド --------------------------------------------------------------
Push-Location $root
try {
    $cargoArgs = @('build', '-p', 'proclog-driver')
    if ($Release) { $cargoArgs += '--release' }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
} finally {
    Pop-Location
}

$outDir = Join-Path $root "target\$profileName"
$pkgDir = Join-Path $outDir 'package'
New-Item -ItemType Directory -Force $pkgDir | Out-Null

Copy-Item (Join-Path $outDir 'proclog_driver.dll') (Join-Path $pkgDir 'proclog_driver.sys') -Force
Copy-Item (Join-Path $outDir 'proclog_driver.pdb') (Join-Path $pkgDir 'proclog_driver.pdb') -Force

# ---- 2. テスト証明書 ---------------------------------------------------------
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $certSubject -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    Write-Host "Creating test certificate '$certSubject' in Cert:\CurrentUser\My"
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $certSubject `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
}
Export-Certificate -Cert $cert -FilePath (Join-Path $pkgDir 'ProcLogTestCert.cer') | Out-Null

# ---- 3. 署名 -----------------------------------------------------------------
$kitsBin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$signtool = Get-ChildItem $kitsBin -Directory |
    Where-Object { $_.Name -match '^10\.' } | Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe not found in Windows Kits' }

$sys = Join-Path $pkgDir 'proclog_driver.sys'
& $signtool sign /fd SHA256 /s My /sha1 $cert.Thumbprint $sys
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed ($LASTEXITCODE)" }

Write-Host ''
Write-Host "Package: $pkgDir"
Get-ChildItem $pkgDir | Format-Table Name, Length, LastWriteTime -AutoSize
