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
- [x] F3/F4: ファイル操作 (作成/オープン・書き込み・削除・名前変更) を捕捉し、専用リング + `IOCTL_PROCLOG_READ_FILE_EVENTS` (プロトコル v3) で受け渡し。
  `proclog-svc --file-events [FILTER]` でコンソールに表示
- [x] F5: `fileops.db` に保存 (プロセスへの紐付け、パスは NT 形式で保存、保持期間 7 日)、`--show-files`
- [x] F6: 性能測定・長時間テスト・保持期間の実データ検証。見つかった問題 (チェックポイント待ち、受信の優先度、
  DB サイズ、空き領域の返却) を修正
- [x] R1/R2: レジストリ操作 (キー作成・値の書き込み・キー削除・値削除) を `CmRegisterCallbackEx` で捕捉し、
  可変長レコードのリング + `IOCTL_PROCLOG_READ_REG_EVENTS` (プロトコル v4, METHOD_OUT_DIRECT) で受け渡し。
  `proclog-svc --reg-events [FILTER]` でコンソールに表示。
- [x] R3: `registry.db` に保存 (プロセスへの紐付け、キーは NT パスのまま、値のデータは BLOB + 読める形の `value` 列、保持期間 7 日)、`--show-reg`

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
& $exe --show-files 50            # fileops.db の直近 50 件のファイル操作を表示
& $exe --show-reg 50              # registry.db の直近 50 件のレジストリ操作を表示
& $exe --quiet --duration 10      # コンソールで 10 秒記録 (サービスを止めてから。Ctrl+C でも終了)
& $exe --file-events work --duration 10   # パスに "work" を含むファイル操作も画面に出す
& $exe --reg-events ProclogTest --duration 10   # キー/値の名前に "ProclogTest" を含むレジストリ操作も画面に出す
```

既定の DB は `C:\ProgramData\proclog\proclog.db` (プロセス)、`C:\ProgramData\proclog\fileops.db` (ファイル操作)、
`C:\ProgramData\proclog\registry.db` (レジストリ操作)。
`--db` / `--file-db PATH` / `--no-file-db` / `--file-retention-days N` (既定 7、0 で消さない) /
`--reg-db PATH` / `--no-reg-db` / `--reg-retention-days N` (既定 7) で変更できる。
`install` に付けるとサービスの起動引数に入る。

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

### fileops.db スキーマ

| テーブル / ビュー | 内容 |
|---|---|
| `sessions` | proclog.db と同じ。加えて `app_dropped` (書き込みが追いつかずアプリ側で捨てた数) |
| `processes` | ファイルを操作したプロセス。`pid` + `start_time` で一意、`image_path`、`last_seen` |
| `paths` | パス文字列 (1 つにつき 1 行)。`file_events` は `path_id` / `new_path_id` で参照する |
| `volumes` | ボリュームのデバイス名とドライブ文字の対応 (`\Device\HarddiskVolume2` → `C:`)。起動時と 1 時間ごとに更新 |
| `file_events` | 1 操作 = 1 行。`op` 1=create / 2=write / 3=delete / 4=rename、`process_id` → `processes.id` |
| `drop_stats` | ドライバの累計ドロップ数 (ファイル側) |
| `file_ops` (ビュー) | 時刻文字列・操作名・プロセス・パスを結合した読みやすい形。`dos_path` / `dos_new_path` で `C:\...` 形式も見られる |

- 例: `SELECT time_utc, op, process, dos_path FROM file_ops WHERE dos_path LIKE 'C:\Users\%' ORDER BY id DESC LIMIT 50;`
- パスはドライバから受け取った NT 形式 (`\Device\HarddiskVolume2\...`、UNC は `\Device\Mup\server\share\...`) のまま保存する。
  `dos_path` は今の `volumes` から作るので、対応の無いボリューム (シャドウコピーなど) は NULL
- スキーマ v1, v2 (検証中の版) の fileops.db は起動時に作り直す (中身は捨てる)
- write はハンドルを閉じた時に 1 行 (回数とバイト数の合計)。`del` などの削除は delete op ではなく
  create 行の `flags & 8` (delete-on-close) で表れることがある (`file_ops.delete_on_close`)
- `processes.source` 1 = ドライバの起動通知で知ったプロセス。この場合 `start_time` は proclog.db の起動行の `timestamp` と同じ値:
  ```sql
  ATTACH 'C:\ProgramData\proclog\proclog.db' AS p;
  SELECT f.*, c.command_line FROM file_events f
    JOIN processes pr ON pr.id = f.process_id
    JOIN p.process_events c ON c.kind = 1 AND c.pid = pr.pid AND c.timestamp = pr.start_time;
  ```
  2 = サービス起動前からいたプロセス (OS に照会、`start_time` はプロセスの作成時刻)、0 = 照会できなかった
- 保持期間 (既定 7 日) を過ぎた行は起動時と 1 時間ごとに少しずつ消す (`auto_vacuum=INCREMENTAL` で領域も返す)
- 書き込みは別スレッドで 1000 件または 1 秒ごと。キューは 5 万件まで、あふれた分は `app_dropped` に数える
- WAL の書き戻し (チェックポイント) は 10 秒ごとに専用スレッドで行う。ディスクが混んでいると 1 回数十秒かかることがあり、
  書き込みスレッドで行うとキューがあふれたため
- 受信スレッドは優先度 HIGHEST、書き込みスレッドは ABOVE_NORMAL (CPU が埋まる負荷でもドライバのリングを先に空ける)
- 停止時は残りを書き終えてから終了する。大量に溜まっていると数十秒かかる (WAL に書いた分は強制終了されても残る)

DebugView (Sysinternals, Capture Kernel) には DriverEntry / unload の行だけが出る。

> ドライバは手動開始 (`start= demand`)。サービス ProcLogSvc の開始時に依存関係で一緒に開始される。
> コンソールのアプリが `\\.\ProcLog` を開いている間に `sc stop` すると `STOP_PENDING` になり、終了時にアンロードされる。
> ProcLogSvc の実行中は依存関係により `sc stop ProcLog` が拒否される (先にサービスを止める)。

### registry.db スキーマ

`C:\ProgramData\proclog\registry.db` (スキーマ v1)。fileops.db と同じく別ファイル・別スレッドで書く。

| テーブル/ビュー | 内容 |
|---|---|
| `reg_events` | 1 操作 1 行。`op` (1 create_key / 2 set_value / 3 delete_key / 4 delete_value)、`key_id`、`value_name`、`value_type`、`data` (BLOB, 1MB で切り詰め)、`data_size` (元のサイズ)、`value` (文字列型はそのまま・MULTI_SZ は改行区切り、数値型は 10 進)、`status`、`flags` |
| `keys` | キーの NT パス (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\<SID>\...`)。1 回だけ保存して id で参照 |
| `processes` | 操作したプロセス (fileops.db と同じ。`pid` + `start_time` で proclog.db の `process_events` と結合できる) |
| `sessions` / `drop_stats` | 実行ごとの記録とドロップ数 |
| `reg_ops` (ビュー) | `time_utc`、`op` 名、`process`、`key`、`value_type` 名などを結合して読みやすくしたもの |

- 記録するのは成功した操作だけ。キー作成は新規作成のみ (既存キーのオープンは含まない)。値の読み取りは記録しない
- 保持期間 (既定 7 日)、バッチ書き込み、チェックポイントスレッド、領域の返却は fileops.db と同じ。
  加えて、キューに溜めるデータは合計 64MB まで (大きい値が続いた時のメモリ上限)

### ドライバの仕様メモ

- キューは 1024 件 (1 件 5272 バイト, ページプール ~5MB)。あふれたら最古を捨て、`dropped_total` に累計を返す
- ロックは KGUARDED_MUTEX (PASSIVE_LEVEL のまま)。ImageFileName 等がページ可能メモリにあり得るため
- デバイスは `IoCreateDeviceSecure` で SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`。非管理者・非昇格の管理者は開けない
- ミニフィルタとしても登録する (`FltRegisterFilter`)。アンロードは Filter Manager 経由 (`filter_unload`) で、`sc stop ProcLog` か `fltmc unload ProcLog`
- インスタンス設定 (Altitude 385217, 全ボリューム) は INF でサービスキーの `Instances` と `Parameters\Instances` の両方に書く
  (Windows 11 24H2 より前は前者しか読まない)。そのため `infverif /w` は ERROR 1323 になるが、`/v` は通る
- `fltmc unload` はサービスが接続中でも外せる。その場合サービスは読み取りエラーで異常終了し、回復動作で再起動を試みる
- ファイルイベントは別リング 4096 件 (1 件 2136 バイト, ページプール ~8.7MB)。通知 Event はプロセス側と共用
- 作成/オープン: 成功したものだけ。ディレクトリは新規作成のみ、属性参照だけのオープン (READ_ATTRIBUTES 等) は除外
- 書き込み: ハンドルごとに post-write で成功分の回数・バイト数を数え、cleanup で 1 件にまとめる (ページング I/O は除外)
- 削除/名前変更: SetInformation (Disposition / Rename、Ex 含む) の成功時。名前変更は変更後パスも記録
- 接続中のサービス自身の操作は除外 (自分の DB 書き込みでループしないため)。パスはデバイス形式 (`\Device\HarddiskVolume2\...`)
- レジストリは `CmRegisterCallbackEx` (Altitude 385217)。キーパスは NT 形式 (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\<SID>\...`) のまま
- キー作成は post-CreateKeyEx で Disposition が REG_CREATED_NEW_KEY のものだけ (既存キーのオープンは除外)。
  値の書き込み・値削除・キー削除は pre でレコードを組み立てて CallContext に置き、post で成功したものだけ積む
- 値の名前・データは呼び出し元 (ユーザーモード可) のメモリなので `MmCopyMemory` でコピーする。
  コピー先は非ページプール必須 (ページプールにしたら IRQL_NOT_LESS_OR_EQUAL で落ちた)。データは 1MB で切り詰め、元のサイズを残す
- レジストリのリングは可変長レコード (ヘッダ 48 バイト + キー + 値の名前 + データ, 8 バイト境界) で 8MB (ページプール)。
  出力バッファが大きいので IOCTL は METHOD_OUT_DIRECT

### テスト結果 (フェーズ 7, Win10 22H2 VM)

- Driver Verifier (`/standard`) 下でロード/アンロード 20 回、`cmd.exe` 3000 個を 8 並列で起動 (41 秒)
  → BSOD なし、6049 イベントをすべて記録、ドロップ 0、プール割り当て失敗 0、サービスのメモリ ~8MB
- `LOCAL SERVICE` から `\\.\ProcLog` を開くとアクセス拒否 (os error 5)。DB・ログも読めない

### テスト結果 (F3/F4, Win10 22H2 VM)

- Set-Content / Add-Content / 64KB×16 書き込み / 名前変更 / 削除 / `del` (delete-on-close) がすべて期待どおりの件数・バイト数で出る
- Driver Verifier (`/standard`) 下で 4 並列のファイル作成・追記・名前変更・削除 6000 組 + `cmd.exe` 300 個 (34 秒)
  → BSOD なし、ファイルイベント 53709 件・プロセスイベント 669 件をドロップ 0 で受信、
  fltmc detach/attach と unload/load 5 回も問題なし、プール割り当て失敗 0、残りはリング 2 つ (ページ 14MB) のみ
- `--file-events` で 1 行ずつ表示するとそれ自体が遅く、上記負荷ではドロップする。件数だけ見るなら `--quiet`

### テスト結果 (F5, Win10 22H2 VM)

- サービス稼働中に同じ負荷 (19 秒): fileops.db に 52135 行を 61 バッチで保存、ドライバ・アプリともドロップ 0、
  サービスのメモリ 15MB。5.4 万行で fileops.db は約 9MB

### テスト結果 (F6, Win10 22H2 VM, 4 vCPU)

計測用の開発ツール (配布物には入らない): `cargo build --release -p proclog-svc --examples`

- `fsbench DIR [files] [threads] [procs]`: 作成・書き込み・追記・名前変更・読み込み・削除の組と `cmd.exe` 起動の速さ
- `sql DB "SQL;SQL" [--write]`: sqlite3 の代わり (`;` 区切りなら最後の文の結果を表示。ATTACH 用)

オーバーヘッド (ドライバ・サービス停止時との比較):

| 負荷 | 停止時 | 記録中 |
|---|---|---|
| fsbench 4000 組 × 4 スレッド | 323〜361 組/秒 | 250〜277 組/秒 (約 2 割遅い) |
| `cmd.exe` 起動 | 8.4〜8.8 ms | 8.8〜9.3 ms |
| robocopy /MT:8 (WinSxS\Manifests, 22878 ファイル) | 40〜47 秒 | 43〜49 秒 |

- fsbench 2 回 + robocopy 2 回 (39 万イベント、ピーク 5000 件/秒程度) でドライバ・アプリともドロップ 0
- 修正前はこの負荷で 2〜4 割を取りこぼしていた。原因と対策:
  - 受信スレッドが CPU を取れずリングがあふれた → 受信スレッドの優先度を HIGHEST に
  - WAL チェックポイントが 1 回最大 60 秒かかり (ディスクが混んでいるため)、書き込みスレッドが止まってキューがあふれた
    → チェックポイントを専用スレッドに分離 (挿入自体は合計 18 秒、チェックポイントは 140 秒以上かかっていた)
  - 1 行 445 バイト → パスを `paths` に分けて約 110〜150 バイトに
- 30 分の長時間テスト (200ms ごとの書き換え・追記・一時ファイル + 5 分ごとに fsbench): 26 万行を記録、
  ドライバのプールはリング分 14.1MB と非ページ 8KB 前後で横ばい、ハンドル数も横ばい。
  サービスのメモリは SQLite キャッシュ (32MB) とパスのキャッシュ (5 万件) が埋まるまで増える (30 分で 45MB)
- 保持期間: 約 45 万行を 8 日前にずらして起動 → 起動時に削除され、使われなくなったパス・プロセスも消え、
  ファイルは 159MB → 53MB に縮んだ (修正前は `incremental_vacuum` が 1 ページ分しか動いておらず縮まなかった)
- proclog.db との結合: ドライバの起動通知で知ったプロセス 373 件すべてが `process_events` の起動行と一致
- 停止時は溜まった分を書き終えるまで待つ (上記負荷の直後で 21 秒)

### トラブルシュート

| 症状 | 原因 |
|---|---|
| `sc start` がエラー 577 | 署名が受け付けられない → テスト署名モード / Secure Boot を確認 |
| DebugView に `PsSetCreateProcessNotifyRoutineEx failed: 0xC0000022` | `/INTEGRITYCHECK` なし (wdk-build が自動付与するはず) |
| BSOD | `C:\Windows\MEMORY.DMP` をホストの WinDbg で開き `!analyze -v`。シンボルパスに `.pdb` の場所を追加 |
