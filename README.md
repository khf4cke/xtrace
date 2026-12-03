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
- [x] フェーズ 4: SQLite (WAL, バッチ INSERT, `processes` ビュー, `--show`)
- [x] フェーズ 5: ユーザー SID・アカウント名 / 整合性レベル / 昇格 / セッション ID / SHA-256 (プロトコル v2, スキーマ v2)
- [x] フェーズ 6: Windows サービス化 (`ProcLogSvc`, 自動開始・遅延, ドライバに依存, 異常終了時に再起動)
- [x] フェーズ 7: デバイス/データフォルダの ACL、Program Files への配置、Driver Verifier・負荷テスト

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

記録 (管理者で実行):

```powershell
.\package\proclog-svc.exe                            # Ctrl+C まで記録 (受信イベントも表示)
.\package\proclog-svc.exe --quiet --duration 10      # 表示なしで 10 秒記録
.\package\proclog-svc.exe --db C:\work\test.db       # DB の場所を変える
.\package\proclog-svc.exe --show 20                  # DB の直近 20 プロセスを表示
```

既定の DB は `C:\ProgramData\proclog\proclog.db`。

### サービスとして常駐させる

```powershell
.\scripts\vm-install-service.ps1 -PackageDir .\package   # 配置 + 登録 + 開始 (更新時も同じ)
.\scripts\vm-uninstall-service.ps1                       # 停止 + 削除 (-RemoveDriver でドライバ登録も削除)
```

- ファイルは `C:\Program Files\proclog` に置かれる (一般ユーザーが書き換えられない場所)。サービス `ProcLogSvc` (LocalSystem) は `proclog-svc.exe --service` で動く
- 自動開始 (遅延)。ドライバ `ProcLog` に依存しているので、SCM がドライバを先にロードする
  (ドライバ自体は手動開始のまま。ブート直後の BSOD ループを避けるため)
- 異常終了時は 5s / 10s / 30s 後に再起動 (0 以外の終了コードでも再起動)
- ログ: `C:\ProgramData\proclog\proclog-svc.log` (10MB を超えたら起動時に `.log.old` へ退避)
- `C:\ProgramData\proclog` (DB・ログ) は install 時に SYSTEM と Administrators だけに絞る (全ユーザーのコマンドラインを含むため)
- 万一ブートのたびに BSOD する場合は、セーフモードで起動して `sc config ProcLogSvc start= demand`

### DB スキーマ

| テーブル / ビュー | 内容 |
|---|---|
| `sessions` | アプリの起動 1 回 = 1 行 (開始/終了時刻、ホスト、受信数、ドライバの累計ドロップ数) |
| `process_events` | 1 イベント = 1 行。`kind` 1=起動 / 2=終了。終了行の `start_id` が対応する起動行を指す |
| `drop_stats` | ドライバの累計ドロップ数が変化した時刻と値 |
| `processes` (ビュー) | 1 プロセス = 1 行 (開始/終了時刻、所要 ms、終了コード、ユーザー、整合性レベル、パス、コマンドライン、SHA-256) |

- 時刻は `timestamp` (FILETIME, UTC, 100ns) と `time_utc` (文字列) の両方を持つ
- ユーザー SID・整合性レベル (`integrity`, RID)・昇格 (`elevated`)・Windows セッション (`win_session`) は
  ドライバが新プロセスのプライマリトークンから取得する (短命なプロセスでも取りこぼさない)
- `user_name` は SID をアプリ側で `LookupAccountSid` したもの (キャッシュあり)
- `sha256` はアプリ側で `\\?\GLOBALROOT` + NT パスを開いて計算する。パス・サイズ・更新時刻が同じならキャッシュを使う。
  ファイルが消えていたりロックされていると NULL
- スキーマ v1 の DB は起動時に自動で列追加される (`PRAGMA user_version` で管理)
- `start_id` はアプリが見た範囲でしか紐付かない (アプリ起動前に始まったプロセス、ドロップされた起動イベントは NULL)
- 例: `SELECT * FROM processes WHERE image_path LIKE '%\powershell.exe' ORDER BY id DESC LIMIT 20;`

DebugView (Sysinternals, Capture Kernel) には DriverEntry / unload の行だけが出る。

> ドライバは手動開始 (`start= demand`)。VM を再起動したら `sc start ProcLog` か `vm-load.ps1` で開始し直す。
> コンソールのアプリが `\\.\ProcLog` を開いている間に `sc stop` すると `STOP_PENDING` になり、終了時にアンロードされる。
> ProcLogSvc の実行中は依存関係により `sc stop ProcLog` が拒否される (先にサービスを止める)。

### ドライバの仕様メモ

- キューは 1024 件 (1 件 5272 バイト, ページプール ~5MB)。あふれたら最古を捨て、`dropped_total` に累計を返す
- ロックは KGUARDED_MUTEX (PASSIVE_LEVEL のまま)。ImageFileName 等がページ可能メモリにあり得るため
- デバイスは `IoCreateDeviceSecure` で SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`。非管理者・非昇格の管理者は開けない

### テスト結果 (フェーズ 7, Win10 22H2 VM)

- Driver Verifier (`/standard`) 下でロード/アンロード 20 回、`cmd.exe` 3000 個を 8 並列で起動 (41 秒)
  → BSOD なし、6049 イベントをすべて記録、ドロップ 0、プール割り当て失敗 0、サービスのメモリ ~8MB
- `LOCAL SERVICE` から `\\.\ProcLog` を開くとアクセス拒否 (os error 5)。DB・ログも読めない

### トラブルシュート

| 症状 | 原因 |
|---|---|
| `sc start` がエラー 577 | 署名が受け付けられない → テスト署名モード / Secure Boot を確認 |
| DebugView に `PsSetCreateProcessNotifyRoutineEx failed: 0xC0000022` | `/INTEGRITYCHECK` なし (wdk-build が自動付与するはず) |
| BSOD | `C:\Windows\MEMORY.DMP` をホストの WinDbg で開き `!analyze -v`。シンボルパスに `.pdb` の場所を追加 |
