# install.ps1 / uninstall.ps1 の共通部分 (dot-source して使う)

$DriverName = 'XTrace'
$SvcName = 'XTraceSvc'
$InstallDir = Join-Path $env:ProgramFiles 'xtrace'
$SvcExe = Join-Path $InstallDir 'xtrace-svc.exe'
$DataDir = Join-Path $env:ProgramData 'xtrace'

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

function Remove-XTraceService {
    if (-not (Get-Service $SvcName -ErrorAction SilentlyContinue)) { return }
    Wait-Stopped $SvcName
    sc.exe delete $SvcName | Out-Null
    Write-Host "Removed service $SvcName"
}

# Driver Store の xtrace パッケージ (oemNN.inf) をすべて外し、残った開発版のサービス登録も消す
function Remove-XTraceDriver {
    Wait-Stopped $DriverName
    Get-WindowsDriver -Online |
        Where-Object { $_.OriginalFileName -like '*\xtrace_driver.inf' } |
        ForEach-Object { Invoke-Native pnputil.exe /delete-driver $_.Driver /uninstall /force }
    if (Get-Service $DriverName -ErrorAction SilentlyContinue) {
        sc.exe delete $DriverName | Out-Null
        Write-Host "Removed driver service $DriverName"
    }
}

# 旧名 proclog の版を外し、データのフォルダを移す (DB のファイル名は proclog.db などのまま)。
# 何度呼んでもよい。ハッシュチェーンは名前に依存しないので、移した DB はそのまま --verify できる
function Remove-LegacyProcLog {
    foreach ($n in 'ProcLogSvc', 'ProcLog') {
        if (Get-Service $n -ErrorAction SilentlyContinue) { Wait-Stopped $n }
    }
    if (Get-Service 'ProcLogSvc' -ErrorAction SilentlyContinue) {
        sc.exe delete ProcLogSvc | Out-Null
        Write-Host 'Removed legacy service ProcLogSvc'
    }
    Get-WindowsDriver -Online |
        Where-Object { $_.OriginalFileName -like '*\proclog_driver.inf' } |
        ForEach-Object { Invoke-Native pnputil.exe /delete-driver $_.Driver /uninstall /force }
    if (Get-Service 'ProcLog' -ErrorAction SilentlyContinue) {
        sc.exe delete ProcLog | Out-Null
        Write-Host 'Removed legacy driver service ProcLog'
    }
    # 旧名のテスト証明書
    foreach ($store in 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\LocalMachine\$store" |
            Where-Object { $_.Subject -eq 'CN=ProcLog Test Cert' } |
            ForEach-Object { Remove-Item $_.PSPath; Write-Host "Removed legacy certificate from LocalMachine\$store" }
    }
    # データ (DB・ログ)。ログは --verify で末尾の確認に使うので名前を合わせて引き継ぐ
    $old = Join-Path $env:ProgramData 'proclog'
    if (Test-Path $old) {
        if (Test-Path $DataDir) {
            Write-Host "WARNING: both $old and $DataDir exist; leaving $old as is"
        } else {
            Move-Item $old $DataDir
            foreach ($s in '', '.old') {
                $log = Join-Path $DataDir "proclog-svc.log$s"
                if (Test-Path $log) { Rename-Item $log "xtrace-svc.log$s" }
            }
            Write-Host "Moved $old to $DataDir"
        }
    }
    # 旧名のプログラムのフォルダ (古い開発版の C:\proclog も)
    foreach ($d in (Join-Path $env:ProgramFiles 'proclog'), 'C:\proclog') {
        if (Test-Path $d) { Remove-Item $d -Recurse -Force; Write-Host "Removed $d" }
    }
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

# ドライバを Driver Store に追加してインストールする (サービス XTrace が作られる)
function Install-XTraceDriver([string]$inf) {
    Invoke-Native pnputil.exe /add-driver $inf /install
    if (-not (Get-Service $DriverName -ErrorAction SilentlyContinue)) { throw "driver service $DriverName was not created" }
}

# $SvcExe をサービスとして登録して開始する
function Register-XTraceService([string]$dbPath) {
    if ($dbPath) { Invoke-Native $SvcExe install --db $dbPath } else { Invoke-Native $SvcExe install }
    Invoke-Native sc.exe start $SvcName
}

function Show-XTraceStatus {
    foreach ($n in $DriverName, $SvcName) {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if ($s) { '{0}: {1} ({2})' -f $n, $s.Status, $s.StartType } else { "${n}: not installed" }
    }
    $img = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$DriverName" -ErrorAction SilentlyContinue).ImagePath
    if ($img) { "driver image: $img" }
}
