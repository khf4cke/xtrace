# proclog

Windows のプロセス起動/終了をカーネルドライバで捕捉し、SQLite に記録する個人用ツール。
テスト署名モードの VM で動かす前提。

## 構成

| パス | 内容 |
|---|---|
| `crates/proclog-common` | ドライバとサービスで共有する `#[repr(C)]` 構造体・IOCTL 定義 (`no_std`) |
| `crates/proclog-driver` | WDM カーネルドライバ (windows-drivers-rs) |
| `crates/proclog-svc` | ユーザーモード側 (受信 → SQLite) |
| `scripts/` | ビルド・署名、配布パッケージ作成、テスト VM の初期設定 |
| `packaging/` | インストーラー定義 (`proclog.iss`) と、配布物に入れる PowerShell スクリプト |

## 進捗

- [x] フェーズ 2: 最小ドライバ (`PsSetCreateProcessNotifyRoutineEx` → `DbgPrint`)
- [x] フェーズ 3: デバイス + リングバッファ (1024 件) + IOCTL / 通知イベント、コンソール表示
- [x] フェーズ 4: SQLite (WAL, バッチ INSERT, `processes` ビュー, `--show`)
- [x] フェーズ 5: ユーザー SID・アカウント名 / 整合性レベル / 昇格 / セッション ID / SHA-256 (プロトコル v2, スキーマ v2)
- [x] フェーズ 6: Windows サービス化 (`ProcLogSvc`, 自動開始・遅延, ドライバに依存, 異常終了時に再起動)
- [x] フェーズ 7: デバイス/データフォルダの ACL、Program Files への配置、Driver Verifier・負荷テスト
- [x] 配布形式: INF/CAT 付きの zip パッケージ、Driver Store 経由のインストール/アンインストール
- [x] インストーラー: Inno Setup の `proclog-setup-<ver>.exe` (アプリと機能からアンインストール可)
- [x] F1: Filter Manager (fltKernel.h) のバインディングを build.rs の bindgen で生成
- [x] F2: ミニフィルタとして登録 (FSFilter Activity Monitor, Altitude 385217)。ファイル操作の捕捉はまだ
- [ ] F3〜F6: ファイル操作の捕捉・受け渡し・fileops.db・検証

## 配布パッケージを作る (ホスト)

```powershell
winget install JRSoftware.InnoSetup    # 初回のみ (インストーラーを作る場合)
.\scripts\package.ps1
```

リリースビルド → `stampinf` (DriverVer) → `inf2cat` → カタログ署名 を行い、`dist\` に次の 2 つを作る。

- `proclog-setup-<ver>.exe` — インストーラー (テスト証明書で署名)。Inno Setup がなければ作らない
- `proclog-<ver>.zip` — スクリプトで入れる版 (中身は下記)

```
proclog-0.1.0\
  install.ps1 / uninstall.ps1 / common.ps1 / setup-actions.ps1 (インストーラー用)
  proclog-svc.exe
  ProcLogTestCert.cer          テスト証明書 (初回に CN=ProcLog Test Cert を CurrentUser\My に作成)
  driver\proclog_driver.inf / .sys / .cat
  symbols\proclog_driver.pdb   WinDbg 用
```

ドライバだけビルドするなら `.\scripts\build-driver.ps1` (`-Release` でリリース)。出力は `target\<profile>\package\`。

## インストール (対象マシン)

### インストーラー

`proclog-setup-<ver>.exe` を実行する (管理者権限を要求する)。更新も同じ exe を実行するだけ。

- テスト署名モードが無効なら、有効にするか確認される → 有効にしたら再起動してもう一度実行
- 配置先は `C:\Program Files\proclog` 固定。ドライバ・サービス・証明書の登録は `setup\setup-actions.ps1` が行う
- アンインストールは「アプリと機能」から。サービス・ドライバ・テスト証明書を外し、DB とログ (`C:\ProgramData\proclog`) は残す
- サイレント: `proclog-setup-<ver>.exe /VERYSILENT /SUPPRESSMSGBOXES` (テスト署名モードが有効なマシンのみ)
- 処理ログ: `%TEMP%\proclog-setup.log` (実行したユーザーの TEMP)

### zip 版 (管理者 PowerShell)

zip を展開して実行する。

```powershell
.\install.ps1 -EnableTestSigning      # 初回のみ: テスト署名モードを有効にする → 再起動
.\install.ps1                          # インストール / 更新 (-DbPath で DB の場所を変更)
.\uninstall.ps1                        # 削除 (-RemoveData で DB・ログも, -RemoveCert で証明書も)
```

- テスト証明書を LocalMachine の Root と TrustedPublisher に登録する
- ドライバは `pnputil /add-driver /install` で Driver Store に入る (primitive driver)。
  実体は `C:\Windows\System32\DriverStore\FileRepository\proclog_driver.inf_amd64_*\`
- 既存のインストール (旧版・`sc create` で作った開発版) は先に外してから入れ直す

開発用 VM の追加設定 (DbgPrint 表示、完全メモリダンプ) は `.\scripts\vm-setup.ps1`。

## 使い方 (管理者で実行)

```powershell
$exe = 'C:\Program Files\proclog\proclog-svc.exe'
& $exe --show 20                  # DB の直近 20 プロセスを表示
& $exe --quiet --duration 10      # コンソールで 10 秒記録 (サービスを止めてから。Ctrl+C でも終了)
```

既定の DB は `C:\ProgramData\proclog\proclog.db`。

### サービス

- `proclog-svc.exe` は `C:\Program Files\proclog` に置かれる (一般ユーザーが書き換えられない場所)。サービス `ProcLogSvc` (LocalSystem) は `proclog-svc.exe --service` で動く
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

> ドライバは手動開始 (`start= demand`)。サービス ProcLogSvc の開始時に依存関係で一緒に開始される。
> コンソールのアプリが `\\.\ProcLog` を開いている間に `sc stop` すると `STOP_PENDING` になり、終了時にアンロードされる。
> ProcLogSvc の実行中は依存関係により `sc stop ProcLog` が拒否される (先にサービスを止める)。

### ドライバの仕様メモ

- キューは 1024 件 (1 件 5272 バイト, ページプール ~5MB)。あふれたら最古を捨て、`dropped_total` に累計を返す
- ロックは KGUARDED_MUTEX (PASSIVE_LEVEL のまま)。ImageFileName 等がページ可能メモリにあり得るため
- デバイスは `IoCreateDeviceSecure` で SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`。非管理者・非昇格の管理者は開けない
- ミニフィルタとしても登録する (`FltRegisterFilter`)。アンロードは Filter Manager 経由 (`filter_unload`) で、`sc stop ProcLog` か `fltmc unload ProcLog`
- インスタンス設定 (Altitude 385217, 全ボリューム) は INF でサービスキーの `Instances` と `Parameters\Instances` の両方に書く
  (Windows 11 24H2 より前は前者しか読まない)。そのため `infverif /w` は ERROR 1323 になるが、`/v` は通る
- `fltmc unload` はサービスが接続中でも外せる。その場合サービスは読み取りエラーで異常終了し、回復動作で再起動を試みる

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
