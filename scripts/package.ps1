<#
.SYNOPSIS
  リリースビルドして、INF/CAT 付きの配布パッケージ dist\proclog-<ver>.zip を作る。
  中身の install.ps1 を対象マシン (テスト署名モード) で管理者として実行する。
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$certSubject = 'CN=ProcLog Test Cert'

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$name = "proclog-$version"
$distDir = Join-Path $root 'dist'
$stage = Join-Path $distDir $name
$zip = Join-Path $distDir "$name.zip"

# ---- ビルド (ドライバは build-driver.ps1 で .sys に署名済みになる) ----
cmd /c "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\build-driver.ps1`" -Release 2>&1" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "build-driver.ps1 failed ($LASTEXITCODE)" }
cmd /c "cargo build --release --manifest-path `"$root\Cargo.toml`" -p proclog-svc -p proclog-gui 2>&1" | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw "cargo build proclog-svc/proclog-gui failed ($LASTEXITCODE)" }
$rel = Join-Path $root 'target\release'

# ---- WDK ツールと証明書 ----
$kitsBin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
function Find-KitTool([string]$arch, [string]$exe) {
    Get-ChildItem $kitsBin -Directory | Where-Object { $_.Name -match '^10\.' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "$arch\$exe" } |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
$signtool = Find-KitTool x64 signtool.exe
$stampinf = Find-KitTool x64 stampinf.exe
$inf2cat = Find-KitTool x86 Inf2Cat.exe
foreach ($t in $signtool, $stampinf, $inf2cat) { if (-not $t) { throw 'WDK tool not found (signtool/stampinf/inf2cat)' } }
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $certSubject -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) { throw "certificate '$certSubject' not found (build-driver.ps1 creates it)" }

# ---- 配置 ----
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
$drvDir = New-Item -ItemType Directory (Join-Path $stage 'driver')
$symDir = New-Item -ItemType Directory (Join-Path $stage 'symbols')
Copy-Item (Join-Path $rel 'package\proclog_driver.sys') $drvDir
Copy-Item (Join-Path $rel 'package\proclog_driver.pdb') $symDir
Copy-Item (Join-Path $rel 'package\ProcLogTestCert.cer') $stage
Copy-Item (Join-Path $rel 'proclog-svc.exe') $stage
Copy-Item (Join-Path $rel 'proclog-gui.exe') $stage
Copy-Item (Join-Path $root 'packaging\*.ps1') $stage

# ---- INF (DriverVer を埋める) → CAT → 署名 ----
$inf = Join-Path $drvDir 'proclog_driver.inf'
Copy-Item (Join-Path $root 'crates\proclog-driver\proclog_driver.inx') $inf
& $stampinf -f $inf -d * -a amd64 -v "$version.0" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "stampinf failed ($LASTEXITCODE)" }
& $inf2cat "/driver:$drvDir" /os:10_X64 /uselocaltime | Out-Null
if ($LASTEXITCODE -ne 0) { throw "inf2cat failed ($LASTEXITCODE)" }
& $signtool sign /q /fd SHA256 /s My /sha1 $cert.Thumbprint (Join-Path $drvDir 'proclog_driver.cat')
if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path "$stage\*" -DestinationPath $zip
Write-Host "Package: $zip"
Get-ChildItem $stage -Recurse -File | ForEach-Object { '  {0,-28} {1,9}' -f $_.FullName.Substring($stage.Length + 1), $_.Length }

# ---- インストーラー (Inno Setup があれば) ----
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    Write-Warning 'Inno Setup 6 (ISCC.exe) が見つからないのでインストーラーは作りません (winget install JRSoftware.InnoSetup)'
    return
}
& $iscc /Q "/DAppVersion=$version" "/DStageDir=$stage" "/DOutDir=$distDir" (Join-Path $root 'packaging\proclog.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }
$setup = Join-Path $distDir "proclog-setup-$version.exe"
& $signtool sign /q /fd SHA256 /s My /sha1 $cert.Thumbprint $setup
if ($LASTEXITCODE -ne 0) { throw "signtool (setup) failed ($LASTEXITCODE)" }
Write-Host ("Installer: {0} ({1:N0} bytes)" -f $setup, (Get-Item $setup).Length)
