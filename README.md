# proclog

Windows のプロセス起動/終了をカーネルドライバで捕捉し、SQLite に記録する個人用ツール。
テスト署名モードの VM で動かす前提。

## 構成

| パス | 内容 |
|---|---|
| `crates/proclog-common` | ドライバとサービスで共有する `#[repr(C)]` 構造体・IOCTL 定義 (`no_std`) |
| `crates/proclog-driver` | WDM カーネルドライバ (windows-drivers-rs) |
| `crates/proclog-svc` | ユーザーモード側 (受信 → SQLite) |
| `scripts/` | ビルド・署名、VM へのロード/アンロード |

## 進捗

- [x] フェーズ 2: 最小ドライバ (`PsSetCreateProcessNotifyRoutineEx` → `DbgPrint`)
- [x] フェーズ 3: デバイス + リングバッファ (1024 件) + IOCTL / 通知イベント、コンソール表示
- [ ] フェーズ 4: SQLite (WAL, バッチ INSERT)
- [ ] フェーズ 5: SID / 整合性レベル / SHA-256 / ドロップ数
- [ ] フェーズ 6: Windows サービス化
- [ ] フェーズ 7: Driver Verifier・負荷テスト

## ビルド (ホスト)

```powershell
.\scripts\build-driver.ps1          # -Release でリリースビルド
```

`target\debug\package\` に以下が出力される。

- `proclog_driver.sys` — テスト署名済みドライバ
- `proclog_driver.pdb` — シンボル (WinDbg 用)
- `ProcLogTestCert.cer` — テスト証明書 (初回に `CN=ProcLog Test Cert` を CurrentUser\My に作成)

> `cargo make` (windows-drivers-rs 標準のパッケージングフロー) も `crates/proclog-driver` で使えるが、
> sc で直接ロードするだけなら INF/CAT は不要なので上のスクリプトで十分。

ユーザーモード側:

```powershell
cargo build -p proclog-svc
```

## VM での実行

`target\debug\package\` と `scripts\` を VM の同じ親フォルダにコピーする (例: `C:\work\package`, `C:\work\scripts`)。

初回のみ (管理者 PowerShell、実行後に再起動):

```powershell
.\scripts\vm-setup.ps1 -CertPath .\package\ProcLogTestCert.cer
```

ロード / アンロード:

```powershell
.\scripts\vm-load.ps1
.\scripts\vm-unload.ps1            # -Delete でサービス登録も削除
```

イベントの表示 (管理者で実行):

```powershell
.\package\proclog-svc.exe                 # Ctrl+C まで
.\package\proclog-svc.exe --duration 10   # 10 秒で終了
```

DebugView (Sysinternals, Capture Kernel) には DriverEntry / unload の行だけが出る。

> ドライバは手動開始 (`start= demand`)。VM を再起動したら `sc start ProcLog` か `vm-load.ps1` で開始し直す。
> アプリが `\\.\ProcLog` を開いている間に `sc stop` すると `STOP_PENDING` になり、アプリが終了した時点でアンロードされる。

### ドライバの仕様メモ

- キューは 1024 件 (1 件 5184 バイト, ページプール ~5MB)。あふれたら最古を捨て、`dropped_total` に累計を返す
- ロックは KGUARDED_MUTEX (PASSIVE_LEVEL のまま)。ImageFileName 等がページ可能メモリにあり得るため
- TODO (フェーズ 7): デバイスの ACL を SYSTEM/Administrators のみに絞る (`IoCreateDeviceSecure`)。現状は既定 ACL

### トラブルシュート

| 症状 | 原因 |
|---|---|
| `sc start` がエラー 577 | 署名が受け付けられない → テスト署名モード / Secure Boot を確認 |
| DebugView に `PsSetCreateProcessNotifyRoutineEx failed: 0xC0000022` | `/INTEGRITYCHECK` なし (wdk-build が自動付与するはず) |
| BSOD | `C:\Windows\MEMORY.DMP` をホストの WinDbg で開き `!analyze -v`。シンボルパスに `.pdb` の場所を追加 |
