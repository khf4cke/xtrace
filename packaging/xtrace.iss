; xtrace インストーラー (Inno Setup 6)。scripts\package.ps1 から ISCC で呼ぶ。
; /DAppVersion=... /DStageDir=... /DOutDir=... を渡す。

[Setup]
AppId={{D3B6F0A2-7C41-4E8B-9F25-61A0C4E7B913}
AppName=xtrace
AppVersion={#AppVersion}
AppVerName=xtrace {#AppVersion}
AppPublisher=xtrace
; スクリプトは C:\Program Files\xtrace 固定を前提にしているので場所は選ばせない
DefaultDirName={autopf}\xtrace
; 旧名 proclog の版から上げるとき (AppId は同じ) も前のフォルダを使わない
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; primitive driver は Windows 10 1903 以降
MinVersion=10.0.18362
OutputDir={#OutDir}
OutputBaseFilename=xtrace-setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayName=xtrace {#AppVersion}

[Languages]
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#StageDir}\xtrace-svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\xtrace-viewer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\XTraceTestCert.cer"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\driver\*"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "{#StageDir}\symbols\*"; DestDir: "{app}\symbols"; Flags: ignoreversion
Source: "{#StageDir}\common.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#StageDir}\setup-actions.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion

; 前の名前のビューア (proclog のフォルダとサービスは setup-actions.ps1 の Prepare で外す)
[InstallDelete]
Type: files; Name: "{autoprograms}\proclog ビューア.lnk"
Type: files; Name: "{autoprograms}\xtrace ビューア.lnk"
Type: files; Name: "{app}\xtrace-gui.exe"

; DB のビューア (DB は管理者だけが読めるので、管理者として実行する)
[Icons]
Name: "{autoprograms}\xtrace viewer"; Filename: "{app}\xtrace-viewer.exe"

[CustomMessages]
japanese.TestSigningOff=テスト署名モードが無効なため、ドライバを読み込めません。%n%nテスト署名モードを有効にしますか? (有効にした後、再起動してからもう一度セットアップを実行してください)
japanese.TestSigningEnabled=テスト署名モードを有効にしました。再起動してからもう一度セットアップを実行してください。
japanese.TestSigningRequired=テスト署名モードが必要です (bcdedit /set testsigning on → 再起動)。
japanese.ActionFailed=%1 に失敗しました。詳細は %2 を参照してください。
english.TestSigningOff=Test signing mode is off, so the driver cannot be loaded.%n%nEnable test signing mode? (Restart and run setup again afterwards.)
english.TestSigningEnabled=Test signing mode was enabled. Restart and run setup again.
english.TestSigningRequired=Test signing mode is required (bcdedit /set testsigning on, then restart).
english.ActionFailed=%1 failed. See %2 for details.

[Code]
// setup-actions.ps1 を実行して終了コードを返す
function RunAction(Dir, Action: String): Integer;
var
  Rc: Integer;
begin
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -ExecutionPolicy Bypass -File "' + Dir + '\setup-actions.ps1" -Action ' + Action,
      '', SW_HIDE, ewWaitUntilTerminated, Rc) then
    Rc := -1;
  Log(Format('setup-actions %s -> %d', [Action, Rc]));
  Result := Rc;
end;

function SetupLogPath(): String;
begin
  Result := ExpandConstant('{%TEMP}\xtrace-setup.log');
end;

// ファイルを置く前: テスト署名モードの確認と、動いているサービスの停止
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Rc: Integer;
begin
  Result := '';
  ExtractTemporaryFile('common.ps1');
  ExtractTemporaryFile('setup-actions.ps1');

  Rc := RunAction(ExpandConstant('{tmp}'), 'Check');
  if Rc = 2 then begin
    if SuppressibleMsgBox(CustomMessage('TestSigningOff'), mbConfirmation, MB_YESNO, IDNO) = IDYES then begin
      if Exec(ExpandConstant('{sys}\bcdedit.exe'), '/set testsigning on', '', SW_HIDE, ewWaitUntilTerminated, Rc) and (Rc = 0) then begin
        NeedsRestart := True;
        Result := CustomMessage('TestSigningEnabled');
      end else
        Result := CustomMessage('TestSigningRequired');
    end else
      Result := CustomMessage('TestSigningRequired');
    exit;
  end;

  if (Rc <> 0) or (RunAction(ExpandConstant('{tmp}'), 'Prepare') <> 0) then
    Result := FmtMessage(CustomMessage('ActionFailed'), ['Prepare', SetupLogPath()]);
end;

// ファイルを置いた後: 証明書・ドライバ・サービスの登録
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if RunAction(ExpandConstant('{app}\setup'), 'Install') <> 0 then
      SuppressibleMsgBox(FmtMessage(CustomMessage('ActionFailed'), ['Install', SetupLogPath()]), mbError, MB_OK, IDOK);
end;

// ファイルを消す前: サービス・ドライバ・証明書の削除 (DB とログは残す)
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    if RunAction(ExpandConstant('{app}\setup'), 'Uninstall') <> 0 then
      SuppressibleMsgBox(FmtMessage(CustomMessage('ActionFailed'), ['Uninstall', SetupLogPath()]), mbError, MB_OK, IDOK);
end;
