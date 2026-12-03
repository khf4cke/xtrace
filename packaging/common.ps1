# install.ps1 / uninstall.ps1 の共通部分 (dot-source して使う)

$DriverName = 'ProcLog'
$SvcName = 'ProcLogSvc'
$InstallDir = Join-Path $env:ProgramFiles 'proclog'
$SvcExe = Join-Path $InstallDir 'proclog-svc.exe'
$DataDir = Join-Path $env:ProgramData 'proclog'

function Assert-Admin {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '管理者として実行してください' }
}

# ネイティブコマンドを実行し、出力を表示して終了コードを確認する
function Invoke-Native([string]$exe) {
    # 5.1 では Stop のまま stderr をリダイレクトすると例外になるので、ここだけ Continue にする
    $ErrorActionPreference = 'Continue'
    $out = & $exe @args 2>&1
    $code = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "  $_" }
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "$exe $args failed ($code)" }
}

function Test-TestSigning {
    (bcdedit /enum '{current}' | Select-String -Pattern '^testsigning\s+Yes' -Quiet)
}

function Wait-Stopped([string]$name) {
    $s = Get-Service $name -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -eq 'Stopped') { return }
    sc.exe stop $name | Out-Null
    for ($i = 0; $i -lt 40 -and (Get-Service $name).Status -ne 'Stopped'; $i++) { Start-Sleep -Milliseconds 500 }
    if ((Get-Service $name).Status -ne 'Stopped') { throw "$name did not stop" }
}

function Remove-ProcLogService {
    if (-not (Get-Service $SvcName -ErrorAction SilentlyContinue)) { return }
    Wait-Stopped $SvcName
    sc.exe delete $SvcName | Out-Null
    Write-Host "Removed service $SvcName"
}

# Driver Store の proclog パッケージ (oemNN.inf) をすべて外し、残った開発版のサービス登録も消す
function Remove-ProcLogDriver {
    Wait-Stopped $DriverName
    Get-WindowsDriver -Online |
        Where-Object { $_.OriginalFileName -like '*\proclog_driver.inf' } |
        ForEach-Object { Invoke-Native pnputil.exe /delete-driver $_.Driver /uninstall /force }
    if (Get-Service $DriverName -ErrorAction SilentlyContinue) {
        sc.exe delete $DriverName | Out-Null
        Write-Host "Removed driver service $DriverName"
    }
    # 旧バージョンの配置 (Program Files 直下の .sys/.pdb, C:\proclog)
    Remove-Item (Join-Path $InstallDir 'proclog_driver.*') -ErrorAction SilentlyContinue
    if (Test-Path 'C:\proclog') { Remove-Item 'C:\proclog' -Recurse -Force }
}

# テスト証明書を LocalMachine の Root / TrustedPublisher に登録 (または削除) する
function Set-TestCertTrust([string]$cerPath, [switch]$Remove) {
    $cer = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cerPath
    foreach ($store in 'Root', 'TrustedPublisher') {
        $p = "Cert:\LocalMachine\$store\$($cer.Thumbprint)"
        if ($Remove) {
            if (Test-Path $p) { Remove-Item $p; Write-Host "Removed test certificate from LocalMachine\$store" }
        } elseif (-not (Test-Path $p)) {
            Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            Write-Host "Imported test certificate into LocalMachine\$store"
        }
    }
}

# ドライバを Driver Store に追加してインストールする (サービス ProcLog が作られる)
function Install-ProcLogDriver([string]$inf) {
    Invoke-Native pnputil.exe /add-driver $inf /install
    if (-not (Get-Service $DriverName -ErrorAction SilentlyContinue)) { throw "driver service $DriverName was not created" }
}

# $SvcExe をサービスとして登録して開始する
function Register-ProcLogService([string]$dbPath) {
    if ($dbPath) { Invoke-Native $SvcExe install --db $dbPath } else { Invoke-Native $SvcExe install }
    Invoke-Native sc.exe start $SvcName
}

function Show-ProcLogStatus {
    foreach ($n in $DriverName, $SvcName) {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if ($s) { '{0}: {1} ({2})' -f $n, $s.Status, $s.StartType } else { "${n}: not installed" }
    }
    $img = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$DriverName" -ErrorAction SilentlyContinue).ImagePath
    if ($img) { "driver image: $img" }
}
