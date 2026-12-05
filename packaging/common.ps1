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

# サービスかドライバが守られている (管理者に止める権限 WP が無い) か
function Test-XTraceLocked {
    foreach ($n in $SvcName, $DriverName) {
        $sd = (sc.exe sdshow $n 2>$null) -join ''
        if ($LASTEXITCODE -ne 0) { continue }
        if ($sd -match '\(A;;([A-Z]*);;;BA\)' -and $Matches[1] -notmatch 'WP') { return $true }
    }
    $false
}

# 守りを外す: 管理者には外せないので、一時的なタスクで SYSTEM として xtrace-svc unlock を実行する
function Unlock-XTrace {
    if (-not (Test-XTraceLocked)) { return }
    if (-not (Test-Path $SvcExe)) { throw "$SvcExe がないため守りを外せません" }
    $task = 'XTraceUnlock'
    $action = New-ScheduledTaskAction -Execute $SvcExe -Argument 'unlock'
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $task
        Start-Sleep -Milliseconds 500
        for ($i = 0; $i -lt 60 -and (Get-ScheduledTask -TaskName $task).State -eq 'Running'; $i++) { Start-Sleep -Milliseconds 500 }
        $rc = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    if ($rc -ne 0 -or (Test-XTraceLocked)) { throw "xtrace-svc unlock failed ($rc)" }
    Write-Host "Unlocked $SvcName / $DriverName"
}

function Remove-XTraceService {
    if (-not (Get-Service $SvcName -ErrorAction SilentlyContinue)) { return }
    Unlock-XTrace
    Wait-Stopped $SvcName
    sc.exe delete $SvcName | Out-Null
    Write-Host "Removed service $SvcName"
}

# Driver Store の xtrace パッケージ (oemNN.inf) をすべて外し、残った開発版のサービス登録も消す
function Remove-XTraceDriver {
    Unlock-XTrace
    Wait-Stopped $DriverName
    Get-WindowsDriver -Online |
        Where-Object { $_.OriginalFileName -like '*\xtrace_driver.inf' } |
        ForEach-Object { Invoke-Native pnputil.exe /delete-driver $_.Driver /uninstall /force }
    if (Get-Service $DriverName -ErrorAction SilentlyContinue) {
        sc.exe delete $DriverName | Out-Null
        Write-Host "Removed driver service $DriverName"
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
