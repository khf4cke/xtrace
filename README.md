# xtrace

Windows のプロセス起動/終了をカーネルドライバで捕捉し、SQLite に記録する個人用ツール。
テスト署名モードの VM で動かす前提。

## 構成

| パス | 内容 |
|---|---|
| `crates/xtrace-common` | ドライバとサービスで共有する `#[repr(C)]` 構造体・IOCTL 定義 (`no_std`) |
| `crates/xtrace-driver` | WDM カーネルドライバ (windows-drivers-rs) |
| `crates/xtrace-svc` | ユーザーモード側 (受信 → SQLite) |
| `crates/xtrace-viewer` | DB のビューア (egui)。プロセスの親子ツリーと、各プロセスが操作したファイル・レジストリ・読み込んだ DLL・通信 |
| `crates/xtrace-pcap` | network.db の通信を pcapng (Wireshark) に書き出す (xtrace-svc とビューアで共用) |
| `crates/xtrace-rdap` | RDAP で IP アドレスの持ち主を調べる (IANA の一覧・回数の上限・個人情報を残さない。xtrace-svc とビューアで共用) |
| `scripts/` | ビルド・署名、配布パッケージ作成、テスト VM の初期設定 |
| `packaging/` | インストーラー定義 (`xtrace.iss`) と、配布物に入れる PowerShell スクリプト |

## 進捗

初版 (0.1.0) までの開発の記録。ここと「テスト結果」に出てくるプロトコル・スキーマの版 (v2〜v10 など) や DB の移行は
初版より前の試作の時のもので、初版でプロトコル (`PROTOCOL_VERSION`) も DB のスキーマ (`DB_SCHEMA_VERSION`) も 1 に戻し、
試作の DB からの移行は無くした (試作の DB は開かない。下の「DB スキーマ」)。

- [x] フェーズ 2: 最小ドライバ (`PsSetCreateProcessNotifyRoutineEx` → `DbgPrint`)
- [x] フェーズ 3: デバイス + リングバッファ (1024 件) + IOCTL / 通知イベント、コンソール表示
- [x] フェーズ 4: SQLite (WAL, バッチ INSERT, `processes` ビュー, `--show`)
- [x] フェーズ 5: ユーザー SID・アカウント名 / 整合性レベル / 昇格 / セッション ID / SHA-256 (プロトコル v2, スキーマ v2)
- [x] フェーズ 6: Windows サービス化 (`XTraceSvc`, 自動開始, ドライバに依存, 異常終了時に再起動)
- [x] フェーズ 7: デバイス/データフォルダの ACL、Program Files への配置、Driver Verifier・負荷テスト
- [x] 配布形式: INF/CAT 付きの zip パッケージ、Driver Store 経由のインストール/アンインストール
- [x] インストーラー: Inno Setup の `xtrace-setup-<ver>.exe` (アプリと機能からアンインストール可)
- [x] F1: Filter Manager (fltKernel.h) のバインディングを build.rs の bindgen で生成
- [x] F2: ミニフィルタとして登録 (FSFilter Activity Monitor, Altitude 385217)。ファイル操作の捕捉はまだ
- [x] F3/F4: ファイル操作 (作成/オープン・書き込み・削除・名前変更) を捕捉し、専用リング + `IOCTL_XTRACE_READ_FILE_EVENTS` (プロトコル v3) で受け渡し。
  `xtrace-svc --file-events [FILTER]` でコンソールに表示
- [x] F5: `file.db` に保存 (プロセスへの紐付け、パスは NT 形式で保存、保持期間 7 日)、`--show-files`
- [x] F6: 性能測定・長時間テスト・保持期間の実データ検証。見つかった問題 (チェックポイント待ち、受信の優先度、
  DB サイズ、空き領域の返却) を修正
- [x] R1/R2: レジストリ操作 (キー作成・値の書き込み・キー削除・値削除) を `CmRegisterCallbackEx` で捕捉し、
  可変長レコードのリング + `IOCTL_XTRACE_READ_REG_EVENTS` (プロトコル v4, METHOD_OUT_DIRECT) で受け渡し。
  `xtrace-svc --reg-events [FILTER]` でコンソールに表示。
- [x] R3: `registry.db` に保存 (プロセスへの紐付け、キーは NT パスのまま、値のデータは BLOB + 読める形の `value` 列、保持期間 7 日)、`--show-reg`
- [x] R5: Driver Verifier (standard) で負荷・アンロード/ロードを通す
- [x] R6: オーバーヘッド測定・30 分の長時間テスト・バックグラウンド量の測定
- [x] 補強 (プロトコル v5, file.db v4, registry.db v2, process.db v3):
  - ファイル: ファイル ID (名前変更・移動・ハードリンクをまたいで同じファイルを追える)、属性/タイムスタンプ変更、
    サイズ変更 (切り詰め)、ハードリンク作成、セキュリティ (ACL) 変更、メモリマップ経由の書き込み、削除の取り消し、
    アクセス拒否された作成/オープン
  - レジストリ: キー名変更、上書き・削除で消える前の値、キー削除時にそのキーにあった値、アクセス拒否された操作
  - 3 つの DB すべてにハッシュチェーン (改ざん検出) と `--verify`
- [x] G1: ビューア `xtrace-viewer.exe` (プロセスの親子ツリー、関係図、プロセスごとのファイル・レジストリ一覧)
- [x] G2: 実行中のプロセスの一覧、親子関係だけの全体図、時間軸の図。名前を xtrace viewer に
  - 保留: 実機の画面での見た目の確認 (全体図・時間軸の色や大きさ、操作感) はまだ
- [x] I1: イメージ (exe / DLL / ドライバ) の読み込みを `PsSetLoadImageNotifyRoutineEx` で捕捉し、`image.db` に保存
  (プロトコル v6、プロセスへの紐付け、SHA-256、署名レベル、保持期間 7 日)、`--show-images`、ビューアの「DLL」タブ
  - OS 起動直後の取りこぼしを再起動で確認 (起動 4 秒後から記録、取りこぼし 0)
- [x] I2: イメージのデジタル署名 (署名者・有効か・埋め込みかカタログか) を調べて image.db に保存 (スキーマ v2)。
  ビューアの「DLL」タブに署名者を出す (署名が無ければ「なし」)
  - スキーマ v3: カタログを引けない時 (OS の終了中など) は「なし」と決めず未確認にして後で調べ直す
  - 署名の確認を別スレッドにして、書き込みを待たせないようにした
- [x] G3: ビューアの「横断検索」(4 つの DB をまとめて、パス・キー・値・SHA-256・署名者・コマンドラインで探し、
  結果からプロセスの詳細へ移る)
- [x] N1: 通信の始まりを WFP (ALE_FLOW_ESTABLISHED V4/V6) のコールアウトで捕捉 (プロトコル v7)、`--net-events`
- [x] N2: `network.db` に保存 (プロセスへの紐付け、保持期間 7 日、ハッシュチェーン)、`--show-net`
- [x] N3: DNS の名前解決を ETW (Microsoft-Windows-DNS-Client) で受け取り、どのプロセスがどの名前を引いたかと、
  通信の相手の名前 (FQDN) を記録
- [x] N4: 通信の中身を STREAM / DATAGRAM_DATA のコールアウトで捕捉 (プロトコル v8、1 通信・片方向あたり既定 1MiB)、
  終わり (送受信バイト数)、TLS の SNI / HTTP の Host。`--export-pcap` で pcapng (Wireshark) に書き出す
- [x] N5: ビューアの「通信」タブ (相手の名前・IP ごと / 時系列、Wireshark 用の書き出し)、横断検索に通信を追加
- [x] N6: 本物の IP パケットを INBOUND/OUTBOUND_IPPACKET V4/V6 のコールアウトで捕捉 (プロトコル v9)、`packets` に保存して
  5 タプルで通信に紐付け。書き出しは本物のパケットがある通信はそれを、無い通信 (古い記録など) は記録から作ったものを書く
- [x] N7: 通信の相手の詳しい情報 (dig のような)。取った DNS の応答をレコードごとに保存し、新しい相手は自分から
  DNS (A / AAAA / MX / TXT / SOA と zone の NS、IP の逆引き) と RDAP (IP の持ち主) で調べる。TLS 1.2 のサーバー証明書も保存。`--show-peer`
- [x] G4: ビューアの見た目を新しく (ライト / ダーク、左のレール、カードと札、ステータスバー、Ctrl+K のコマンドパレット)
- [x] H1: 固定ドライブのすべてのファイルの SHA-256 を `hash.db` に保存。止まっていた間の変更は起動時に NTFS の変更ジャーナルと全件の差分で確かめ、その後は
  ファイル操作 (作成・書き換え・削除・名前の変更・ハードリンク) をきっかけに計算し直す (ハッシュチェーン付きの履歴)、`--show-hashes`

## 配布パッケージを作る (ホスト)

```powershell
winget install JRSoftware.InnoSetup    # 初回のみ (インストーラーを作る場合)
.\scripts\package.ps1
```

リリースビルド → `stampinf` (DriverVer) → `inf2cat` → カタログ署名 を行い、`dist\` に次の 2 つを作る。

- `xtrace-setup-<ver>.exe` — インストーラー (テスト証明書で署名)。Inno Setup がなければ作らない
- `xtrace-<ver>.zip` — スクリプトで入れる版 (中身は下記)

```
xtrace-0.1.0\
  install.ps1 / uninstall.ps1 / common.ps1 / setup-actions.ps1 (インストーラー用)
  xtrace-svc.exe
  xtrace-viewer.exe              ビューア
  XTraceTestCert.cer          テスト証明書 (初回に CN=XTrace Test Cert を CurrentUser\My に作成)
  driver\xtrace_driver.inf / .sys / .cat
  symbols\xtrace_driver.pdb   WinDbg 用
```

ドライバだけビルドするなら `.\scripts\build-driver.ps1` (`-Release` でリリース)。出力は `target\<profile>\package\`。

## インストール (対象マシン)

### インストーラー

`xtrace-setup-<ver>.exe` を実行する (管理者権限を要求する)。更新も同じ exe を実行するだけ。
ただし入れてあるドライバが守っている (下の「サービス」) 間は、更新・アンインストールの前にホストで署名付きの解除をする
(`.\scripts\unlock-vm.ps1`、30 分有効)。`-Deploy` を付けると続けて VM の `C:\work\deploy.ps1` も実行する。

- テスト署名モードが無効なら、有効にするか確認される → 有効にしたら再起動してもう一度実行
- 配置先は `C:\Program Files\xtrace` 固定。ドライバ・サービス・証明書の登録は `setup\setup-actions.ps1` が行う
- アンインストールは「アプリと機能」から。サービス・ドライバ・テスト証明書を外し、DB とログ (`C:\ProgramData\xtrace`) は残す
- サイレント: `xtrace-setup-<ver>.exe /VERYSILENT /SUPPRESSMSGBOXES` (テスト署名モードが有効なマシンのみ)
- 処理ログ: `%TEMP%\xtrace-setup.log` (実行したユーザーの TEMP)

### zip 版 (管理者 PowerShell)

zip を展開して実行する。

```powershell
.\install.ps1 -EnableTestSigning      # 初回のみ: テスト署名モードを有効にする → 再起動
.\install.ps1                          # インストール / 更新 (-DbPath で DB の場所を変更)
.\uninstall.ps1                        # 削除 (-RemoveData で DB・ログも, -RemoveCert で証明書も)
```

- テスト証明書を LocalMachine の Root と TrustedPublisher に登録する
- ドライバは `pnputil /add-driver /install` で Driver Store に入る (primitive driver)。
  実体は `C:\Windows\System32\DriverStore\FileRepository\xtrace_driver.inf_amd64_*\`
- 既存のインストール (旧版・`sc create` で作った開発版) は先に外してから入れ直す

開発用 VM の追加設定 (DbgPrint 表示、完全メモリダンプ) は `.\scripts\vm-setup.ps1`。

## 使い方 (管理者で実行)

```powershell
$exe = 'C:\Program Files\xtrace\xtrace-svc.exe'
& $exe --show 20                  # DB の直近 20 プロセスを表示
& $exe --show-files 50            # file.db の直近 50 件のファイル操作を表示
& $exe --show-reg 50              # registry.db の直近 50 件のレジストリ操作を表示
& $exe --show-images 50          # image.db の直近 50 件のイメージ (exe / DLL / ドライバ) の読み込みを表示
& $exe --show-net 50              # network.db の直近 50 件の通信 (プロセス・相手の名前・IP・ポート) と DNS の問い合わせを表示
& $exe --export-pcap C:\work\cap.pcapng         # 直近 200 件の通信を pcapng (Wireshark) に書き出す
& $exe --export-pcap C:\work\cap.pcapng 12,15   # flows.id を指定して書き出す
& $exe --show-peer example.com                  # 相手 (名前か IP) の DNS・持ち主・TLS 証明書・通信したプロセス
& $exe --show-hashes 50           # hash.db の直近 50 件のハッシュの履歴とスキャンの進み具合を表示
& $exe --verify                   # すべての DB のハッシュチェーンを検証 (改ざんがあれば BROKEN と終了コード 1)
& $exe --verify --anchors FILE     # さらに、ほかのマシンに控えたチェーンの先頭と照合する (下の「改ざん検出」)
& $exe --chain-heads               # 各チェーンの先頭 (HEAD <表> <id> <ハッシュ>)
& $exe --quiet --duration 10      # コンソールで 10 秒記録 (サービスを止めてから。Ctrl+C でも終了)
& $exe --file-events work --duration 10   # パスに "work" を含むファイル操作も画面に出す
& $exe --reg-events XtraceTest --duration 10   # キー/値の名前に "XtraceTest" を含むレジストリ操作も画面に出す
& $exe --image-events amsi --duration 10   # パスに "amsi" を含むイメージの読み込みも画面に出す
& $exe --net-events 443 --duration 10      # 行に "443" を含む通信 (と DNS の問い合わせ、中身の受信) も画面に出す
```

既定の DB は `C:\ProgramData\xtrace\process.db` (プロセス)、`C:\ProgramData\xtrace\file.db` (ファイル操作)、
`C:\ProgramData\xtrace\registry.db` (レジストリ操作)、`C:\ProgramData\xtrace\image.db` (イメージの読み込み)、
`C:\ProgramData\xtrace\network.db` (通信と DNS)、`C:\ProgramData\xtrace\hash.db` (ファイルの SHA-256)。
`--db` / `--file-db PATH` / `--no-file-db` / `--file-retention-days N` (既定 7、0 で消さない) /
`--reg-db PATH` / `--no-reg-db` / `--reg-retention-days N` (既定 7) /
`--image-db PATH` / `--no-image-db` / `--image-retention-days N` (既定 7) /
`--net-db PATH` / `--no-net-db` / `--net-retention-days N` (既定 7) /
`--hash-db PATH` / `--no-hash-db` / `--hash-retention-days N` (履歴の保持日数。既定 0 = 消さない) /
`--net-capture-bytes N` (1 通信・片方向あたり保存する中身のバイト数。既定 1048576、0 で中身を保存しない、`all` で上限なし)
`--net-packet-bytes N` (本物の IP パケットを 1 つあたり何バイトまで取るか。既定 65575 = 全部、0 でパケットを取らない)
`--no-net-lookup` (相手を自分から調べない) / `--no-rdap` (RDAP を使わない) / `--rdap-url URL` (決まった RDAP の入口を使う。末尾に IP アドレスを付ける。既定は IANA の一覧で各 RIR に直接聞く)
で変更できる。
`install` に付けるとサービスの起動引数に入る。

RDAP の利用条件について: 相手の IP アドレスを各 RIR に送ることになる。ARIN の Whois/RDAP の利用条件は
ネットワーク運用や不正利用の調査を目的として認める一方、「商用のサービスや製品の一部として」使うことと、
データを再公開・再販することを禁じている。RIPE NCC も許可のない複製・再配布を禁じ、個人情報を含む応答に
1 日あたりの上限を設けている。xtrace を自分や社内のマシンの監視に使う分にはこれらの目的に入るが、製品として
売る・顧客向けのサービスに組み込む場合は ARIN (info@arin.net) などに確認すること。確認できるまでは `--no-rdap` で止められる。
調べた結果 (network.db) を公開・配布しないこと。

### ビューア (xtrace-viewer)

スタートメニューの「xtrace viewer」、または `C:\Program Files\xtrace\xtrace-viewer.exe [DB のフォルダ]`
(既定 `C:\ProgramData\xtrace`)。DB は管理者だけが読めるので、リリース版は管理者として起動する (UAC が出る)。
DB は読み取り専用で開くので、サービスが動いたままでよい。

- 見た目: OS のライト / ダークに合わせる (左下のボタンで OS に合わせる → ライト → ダークを切り替え)。
  文字は Yu Gothic UI / Segoe UI、パス・ハッシュは Cascadia Mono
- 上: DB のフォルダ、表示期間 (直近 1 時間 / 24 時間 / 7 日 / 全期間)、「読み直す」、右に検索 (Ctrl+K)
- Ctrl+K (または右上の検索): コマンドパレット。打つとプロセス (名前・PID・コマンドライン) をその場で出し、
  Enter で 5 つの DB を横断検索して種類ごとに上位を出す。↑↓ で選び Enter で開く、Esc で閉じる
- 左端のレール: 「プロセスの詳細」「親子関係の全体図」「時間軸」「横断検索」「イメージ」「改ざんの検出」の切り替え
- 「改ざんの検出」: 「検証する」で開いているフォルダの DB のハッシュチェーンを確かめ、表ごとに結果を出す (下の「改ざん検出」)
- 下のステータスバー: 読み込みの状態、プロセス数 (実行中)、読み込みにかかった秒数、表示期間、RDAP の回数、DB の大きさ
- 左「ツリー」: プロセスの親子ツリー。名前・PID・コマンドラインで絞り込める。右の札の `F` はファイル操作、
  `R` はレジストリ操作、`N` は通信の件数 (表示期間内)。名前の左の赤い点は管理者 (昇格済み)。
  灰色は実行中でないもの。親が表示期間より前に起動していても、ツリーがつながるよう親を読み足す。
  左「実行中」: まだ動いているプロセスだけの木 (親は一番近い実行中の先祖)。終了の記録が無く、
  OS の最後の起動以降に始まったものを実行中とみなす。起動時刻は、この PC の DB なら OS から、
  別の PC からコピーした DB なら System (pid 4) が起動した smss.exe の記録から取る
  (どちらも無ければ最新のセッション)。同じ PID が後で使われていれば終わったものとする。
  左「操作の多い順」: 操作のあったプロセスを件数順に平らに並べる (「子孫も含めて数える」で子孫の分も足す)。
  左の「並び」: 既定 (起動の順。操作の多い順は件数順)・名前・PID・開始・終了・操作数 (F + R)・通信数 (N) で並べ替え、
  横のボタンで昇順と降順を切り替える。ツリーと実行中は親子の形のまま、同じ親の子どうしを並べ替える
  (検索中は一致したものを平らに並べ替える)。終了で並べると、終了の記録の無いもの (実行中など) は昇順で一番後ろ
- 「プロセスの詳細」: 上に先祖のパンくず (クリックで移る)、名前と札 (PID・管理者・整合性レベル・ユーザー・実行中 / 終了)、
  実行時間・ファイル / レジストリ・DLL・通信 (ICMP のエラーの数) のカード。その下に以下のタブ
- 「プロセスの詳細」の「関係図」: 選んだプロセスの先祖 → 本人 (青) → 子孫の木。赤枠は管理者 (昇格済み)。
  ノードをクリックするとそのプロセスに移る。子孫は 400 個まで
- 「プロセスの詳細」の「操作の対象」: 操作の種類ごとの件数の棒グラフと、本人がよく操作したファイル (青)・レジストリキー (橙) を
  各 15 個まで線でつないだ図 (線の太さ = 回数)。対象をクリックすると、その対象の操作を時系列で出す
- 「プロセスの詳細」の「ファイル」「レジストリ」: 対象ごと (操作回数の多い順、使った操作の種類、最初・最後の時刻) と
  時系列 (1 件ずつ、値・前の値などの詳細付き、先頭 20000 件まで) を切り替える。パス・キーで絞り込める。失敗した操作は赤
- 「ファイル」には hash.db の SHA-256 も出す。中身を変える操作 (書き込み・サイズの変更・新規作成や上書き、名前の変更・
  ハードリンクは新しいパス) はその後 120 秒以内に記録されたハッシュ (無ければ同じ中身で書き直したとみなして操作の時点の記録)、
  それ以外 (開いただけ・削除など) は操作の時点の記録。対象ごとの一覧は最後の操作の後の中身。
  マウスを乗せると記録の時刻・種類 (初回のスキャン・作成や書き換えなど)・きっかけの PID・サイズが出る。
  記録が無い (対象外の場所・スキャンがまだ届いていない) と「-」、使用中で読めない・削除済みは橙
- ファイルの行 (対象ごと・時系列のどちらでも) をクリックすると「ファイルの中身の履歴」の窓が開き、そのパスの
  hash.db の記録を古い順に出す (記録した時刻・種類・SHA-256・サイズ・きっかけの PID)。前の記録から中身が変わった行は青、
  削除は赤。名前の変更は「← 元のパス」(このパスへ来た) と「→ 先のパス」(ここから移った) で出し、その行をクリックすると
  そのパスの履歴へ移る (名前を変えながら使われたファイルを前後にたどれる)
- 「プロセスの詳細」の「DLL」: 読み込んだイメージ (exe 本体・DLL。System はドライバ) を最初の読み込みの順に。
  署名者 (デジタル署名の証明書の名前。署名が無ければ橙の「なし」、署名はあるが信頼できなければ橙で「(信頼されていない)」付き、
  ファイルが消えていて調べられなければ「(ファイルを開けない)」)、回数、ディスクの記録、SHA-256。
  署名者にマウスを乗せると OS が読み込み時に確かめた署名レベルも出る。パスで絞り込める。
  「ディスクの記録」は読み込んだ時の SHA-256 (image.db) と、その時点のディスク上のファイルの記録 (hash.db。
  読み込みより前の記録が無ければその後の最初の記録) を比べて「一致」(緑) / 「違う」(赤) / 「記録なし」を出す
- 「プロセスの詳細」の「通信」: 対象ごと (相手の名前ごと。名前は TLS の SNI / HTTP の Host、無ければ DNS の応答から。
  どちらも無ければ IP で、灰色) に IP・宛先 (プロトコルとポート。相手から来た通信は「(受信)」とこちらのポート)・回数・
  送受信のバイト数・保存した中身のバイト数、時系列 (1 通信ずつ、向き → 外へ / ← 相手から) を切り替える。
  名前・IP で絞り込める。行 (対象ごとでは相手、時系列では 1 通信) をクリックすると、一覧の下に
  その相手の詳しい情報 (`--show-peer` と同じ: DNS の各レコード・IP の持ち主・TLS 証明書・通信したプロセス。
  時刻は証明書の有効期限も含めてローカル時刻) を出す。「この相手との通信を時系列で」「コピー」「閉じる」、もう一度クリックでも閉じる。
  「持ち主を RDAP で今調べる」の相手のアドレスのボタンで、その場で RDAP に問い合わせて組織・範囲・国・AS を一番上に出す
  (サービスと同じく IANA の一覧で各 RIR に直接聞く。回数と間隔はサービスと共有 (下の RDAP の説明)。そのうちビューアからは
  24 時間に 100 回まで。結果は保存せず、担当者の連絡先は出さない)。ボタンの横に 24 時間の回数が出る。
  上限に達した時や RDAP サーバーに拒否されて止めている時は、画面の一番上に黄色の帯で出す (いつまでかも)。
  「Wireshark 用に書き出す」は表示している通信を pcapng にしてダウンロード フォルダ (`xtrace-<名前>-<pid>-<時刻>.pcapng`) に置く。
  「このプロセス / 同じイメージのすべて」で、同じ実行ファイル (NT パス。大文字・小文字は区別しない) で動いた
  表示期間内のすべてのプロセスの通信をまとめて出す。対象ごとには通信したプロセス、時系列には 1 通信ずつの「名前 (PID)」が付く
- 「親子関係の全体図」: 表示中のすべてのプロセス (左が「実行中」なら実行中のものだけ) を親子関係だけで描く。
  Ctrl+ホイールで拡大・縮小、ドラッグで移動。子を持たない同名のプロセスが同じ親の下に 3 つ以上あれば
  「名前 ×個数」の 1 つの箱にまとめる。緑の点は実行中。箱をクリックするとそのプロセスを選ぶ
- 「時間軸」: 左の一覧に出ているプロセスを、起動から終了までの横棒で並べる (緑 = 実行中、
  薄い灰色 = 終了の記録が無いが実行中でもないもの)。上は全プロセスのファイル・レジストリ操作の数
  (高さは平方根)。Ctrl+ホイールで拡大・縮小、ドラッグで移動、ダブルクリックで元に戻す
- 「イメージ」: 左の一覧が実行ファイル (NT パス。大文字・小文字は区別しない) ごとになる。各行に名前・フォルダ・
  プロセスの数 (×N)・通信の数 (N)。通信の多い順・プロセス数・名前で並べ替え、パスで絞り込める。
  選ぶと右に、その実行ファイルで動いたプロセスの数 (実行中)・通信・相手の数・ファイル / レジストリのカードと、
  「通信」(すべてのプロセスの通信を相手ごと / 時系列で。通信したプロセス付き。相手のクリック・書き出しはプロセスの詳細と同じ) と
  「プロセス」(1 プロセス 1 行。クリックでそのプロセスの詳細へ) を出す。
  プロセスの詳細の「通信」の「同じイメージのすべて」の「イメージの画面で開く」からも来られる
- 「横断検索」: 5 つの DB から部分一致 (大文字・小文字は区別しない) で探し、プロセスと対象ごとにまとめて並べる。
  探すもの: プロセスの実行ファイル・コマンドライン・SHA-256 / ファイルのパス (名前変更の行き先も) /
  レジストリのキー・値の名前・書き込んだ値・上書きや削除の前の値 / DLL などのパス・SHA-256・署名者 /
  通信の相手の名前 (SNI・Host・DNS)・IP (「example.com」で、どのプロセスがそこへつないだかが分かる)。
  `C:\...` の形のパスは `\Device\HarddiskVolumeN\...` に直しても探す。表示期間内の記録だけを探し、
  種類ごとに 2,000 件まで (回数の多い順)。種類で絞れる。行をクリックすると、そのプロセスの詳細の該当する一覧
  (ファイル・レジストリ・DLL・通信) をその対象で絞り込んで出す。VM の DB (file.db 1.26M 行、registry.db 0.7M 行) の全期間で 1 秒前後
- 5 つの DB は (pid, 開始時刻) でつなぐ。サービスより前から動いていたプロセスは file.db / registry.db / image.db / network.db の
  記録から作るので親は分からない (ツリーの根に並ぶ)。OS に照会した開始時刻は起動通知の時刻と数ミリ秒ずれるので、
  同じ pid で 1 秒以内なら process.db のプロセスと同じものとみなす
- 画面の時刻はすべて OS のタイムゾーンでのローカル時刻 (DB には UTC の FILETIME で入っていて、表示する時に直す)。
  別の PC からコピーした DB も、ビューアを動かしている PC のタイムゾーンで出す。
  `xtrace-svc --show*` など、サービスのコマンドの出力は UTC (末尾に Z)
- 開発中はデバッグビルド (`cargo run -p xtrace-viewer -- <コピーした DB のフォルダ>`) を使う。
  リリースビルドは管理者マニフェスト付きなので、`cargo test --release` のテスト exe も昇格を求めて動かない。
  実 DB での読み込みテスト: `$env:XTRACE_DB_DIR='<フォルダ>'; cargo test -p xtrace-viewer real_db -- --ignored --nocapture`
- 動いている DB をコピーするときは、本体と `-wal` を別々にコピーすると食い違って壊れる。
  `sql.exe <db> "VACUUM INTO 'C:\work\copy.db'"` のように SQLite で一貫したコピーを作る

### サービス

- `xtrace-svc.exe` は `C:\Program Files\xtrace` に置かれる (一般ユーザーが書き換えられない場所)。サービス `XTraceSvc` (LocalSystem) は `xtrace-svc.exe --service` で動く
- インストール直後に開始し、OS 起動時も自動開始 (遅延なし) で起動直後から記録する。
  ドライバ `XTrace` は OS 起動の早い段階で読み込まれ (システム開始)、サービスがつながるまでの分をリングに溜める。
  リングがあふれた分は古い方から捨てて `dropped_total` に数える
- 異常終了時は 5s / 10s / 30s 後に再起動 (0 以外の終了コードでも再起動)
- 止められないように守る。2 段になっている:
  - 権限 (`guard.rs`、install の最後に行う): サービス `XTraceSvc` とドライバ `XTrace` の SCM の権限を、止める・設定を変える・削除する・
    権限を変えるは SYSTEM だけにし (Administrators は状態を見る・開始するだけ)、所有者も SYSTEM にする。レジストリのサービスのキー
    `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\XTraceSvc` と `...\XTrace` (下のキーも) は継承を切って SYSTEM だけが書ける
  - ドライバ (`xtrace-driver/src/protect.rs`): 管理者・SYSTEM のユーザーモードからの次の操作を拒否する
    - ドライバのアンロード・切り離し (`fltmc unload` / `fltmc detach` / `sc stop XTrace`): `filter_unload` が STATUS_FLT_DO_NOT_DETACH を返す
    - サービスとドライバのレジストリのキー (どの制御セットでも) の値の書き込み・削除、キーの削除・名前変更・権限の変更。
      親 (`SYSTEM`・制御セット・`Services`) の名前変更・復元 (RestoreKey)・差し替え (ReplaceKey) も
    - サービスのプロセスへのハンドルから、終了・スレッド作成・メモリの書き込み・ハンドルの複製・一時停止などの権限を外す
      (ObRegisterCallbacks。スレッドも同様)。`taskkill /F` は「アクセスが拒否されました」になる。
      ただし PPL (保護されたプロセス) として動く lsass.exe (`\Windows\System32\lsass.exe`、pid を覚える) からのハンドルにだけ、
      メモリの操作・書き込みとハンドルの複製を残す。TLS (Schannel) は LSA がクライアントのメモリに結果を書くので、外すとサービスの
      HTTPS (RDAP) が「要求されたセキュリティ パッケージがありません」(0x80090305) で失敗する。PPL でない lsass は管理者がメモリに
      コードを入れられるので、そこからの穴にならないよう残さない。このため LSA の保護
      (`\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Lsa` の `RunAsPPL` = 1 と再起動) が要る。
      無効ならサービスは起動時にログに警告を出す (RDAP だけ失敗し、ほかの記録は続く)。終了・スレッド作成・一時停止は lsass からも外す。
      VM で試した結果: `RunAsPPL` が無い時は起動時に警告が出た。1 にして再起動すると lsass は保護レベル 4 で起動し (System ログの
      Wininit 12)、警告は出ず、守られたまま RDAP が 200 で 16 件引けた。`taskkill /F` は引き続き拒否された
    - `C:\Program Files\xtrace` の下と Driver Store の `xtrace_driver.inf_*` の下を、書き込み・削除・権限の変更ができるように開く・作ることと、
      削除・名前変更・ハードリンクの作成。そこへの名前変更・ハードリンク (exe の置き換え・DLL の植え込み)、`\Program Files` など親フォルダの
      名前変更・削除も拒否する。名前は正規化して比べるので短い名前 (`PROGRA~1\XTRACE~1.EXE`) でも同じ。ファイル ID で開いたものは開いた後に確かめて取り消す
    - `C:\ProgramData\xtrace` (DB・ログ) の下も、書き換え・削除・名前変更・権限の変更と、フォルダの名前変更を拒否する。
      サービスのプロセスだけは書ける。読み取り (ビューア・`--show`・`--verify`・`VACUUM INTO` でのコピー) はできる。
      SQLite は読むだけでも WAL の索引 (`-shm`) を書き込みで開くので、`-shm` は削除・権限の変更なしなら書き込みで開いてよい
    - サービス以外からのデバイスの読み出し (イベントの横取り) と、ほかのプロセスからの通知先の登録 (通知先を登録できるのは
      `\Program Files\xtrace\xtrace-svc.exe` だけで、すでにつながっている時は断る)
    - サービスは守られている間の停止の要求 (SYSTEM の `sc stop` も) を断る (OS のシャットダウンでは止まる)。
      守っている間は SCM に STOP を受け付けると報告しない (1 秒ごとにドライバの状態を見て報告し直す) ので、SCM が 1052 で断る。
      サービスのハンドラで断ると、SCM は停止の処理中とみなし続けて解除した後の停止も 1061 で断るため、ハンドラで断るのは
      守りが戻った直後の 1 秒ほどだけ。`xtrace-svc unlock` は STOP を受け付けるようになるまで待ち、インストーラは 1061 ならプロセスを終わらせる
  - ドライバの守りは、読み込み時にサービスが登録済みなら最初から有効 (OS の起動時)。インストール中に読み込まれた時はサービスが初めてつないだ時に有効になる
  - 外すには署名が要る: VM で `xtrace-svc challenge` がドライバに使い捨ての nonce を作らせ、ホストで `xtrace-svc sign-unlock <nonce>` が
    秘密鍵 (`%USERPROFILE%\.xtrace\unlock.key`、Ed25519) で署名し、VM で `xtrace-svc unlock <署名>` を渡すと、ドライバは埋め込んだ公開鍵
    (`crates\xtrace-common\unlock.pub`) で確かめて 30 分だけ守りを外し、続けて SCM・レジストリの権限も既定に戻す。
    ホストの `.\scripts\unlock-vm.ps1` がこの 3 つを ssh で行う。すぐ戻すときは `xtrace-svc lock` (`unlock-vm.ps1 -Lock`)。
    鍵は `xtrace-svc keygen` で作る (あれば作り直さず公開鍵を表示)。鍵を作り直したら unlock.pub を書き換えてドライバを作り直す。
    秘密鍵はリポジトリに入れない。失くすと、守っているマシンはセーフモードからしか戻せない
  - インストーラは更新・アンインストールの前に管理者として `xtrace-svc unlock` (署名なし) を実行し、ドライバが守っていれば
    「先に unlock-vm.ps1 を」と止まる (`common.ps1` の `Unlock-XTrace`)
  - ブート構成 (BCD) の書き換えは拒まず、サービスがログに `warning: boot configuration (BCD) changed: pid ...` と残す
    (セーフモードでの起動やテスト署名の無効化に使えるため。起動のたびに書く smss.exe は除く)。守るキーへの拒否した変更も警告する
  - 守れないもの: セーフモード (ドライバを読み込まない。下の復旧の逃げ道) と BCD、カーネルのドライバを入れられる者、
    サービスが異常終了した後の再起動までの数秒、ディスクを外して別の OS から書き換えること
  - VM で試した結果 (管理者と SYSTEM の両方): `fltmc unload` / `fltmc detach` は 0x801f0010、`sc stop` (SYSTEM でも止まらず RUNNING のまま)、
    `reg add` の Start / 値の追加、Instances の削除、キーの所有者の変更、`taskkill /F` / `Stop-Process`、2 つ目の xtrace-svc の接続、
    署名なし・誤った署名の unlock、`version.dll` の作成、exe の書き込み・名前変更・削除・置き換え (`move /y`)・ハードリンク・`takeown`・`icacls`、
    短い名前での書き込み、ファイル ID での削除用のオープン、フォルダと Driver Store のフォルダの名前変更、`.sys` の書き込みはすべて拒否された。
    exe の読み取り (ハッシュ) はできる。再起動後も最初から守っていた。署名付きの解除からの入れ替え (`unlock-vm.ps1 -Deploy`) も動く。
    `C:\ProgramData\xtrace` の試し用のファイルの削除 (`Remove-Item` / `del /f`)・書き込み・名前変更・上書きの移動・`icacls`・新しいファイルの作成・
    フォルダの名前変更も管理者と SYSTEM の両方で拒否され、読み取り・`sql.exe` での読み出し・`VACUUM INTO` のコピーはでき、サービスは DB とログを書き続けた。
    SYSTEM の `sc stop` は 1052 で断られ、解除した後はすぐ止められた。再起動後も、つなぐ前のサービスが DB を開いて書き続けた。
    11MB のログは守ったままの起動で `.log.old` に退避された。再起動後に守ったまま RDAP で 10 件調べられ、`taskkill /F` は拒否されたまま
- ログ: `C:\ProgramData\xtrace\xtrace-svc.log` (10MB を超えたら起動時に `.log.old` へ退避)
- `C:\ProgramData\xtrace` (DB・ログ) は install 時に SYSTEM と Administrators だけに絞る (全ユーザーのコマンドラインを含むため)。
  さらにドライバが守っている間は、管理者・SYSTEM でも DB とログを消したり書き換えたりできない (上の「ドライバの守り」)
- 起動直後は、ハッシュの全体スキャンが止まるまで停止に 2 分ほどかかることがある。インストーラは 3 分まで待つ
- 万一ブートのたびに BSOD する場合や、解除の鍵を失くした場合は、セーフモード (ドライバは読み込まれない) で起動して、管理者のコマンドプロンプトで
  `"C:\Program Files\xtrace\xtrace-svc.exe" unlock` → `sc config XTrace start= demand` と `sc config XTraceSvc start= demand`
  (ドライバが無いので署名は要らない。所有権を取ってから既定の権限に戻す)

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
- 6 つの DB (process / file / registry / image / network / hash) は同じ版 (`PRAGMA user_version` = 1、初版) と xtrace の印
  (`PRAGMA application_id` = 0x78747263 "xtrc") を持つ。初版より前の試作で作った DB (印が無い) や版の違う DB は、
  表の形が違うまま書き込まないよう、サービスもビューアも開かない (別の場所へ移すと、サービスが新しく作る)。
  表や列を変える時は版を上げ、サービスに前の版からの移行を書く
- `start_id` はアプリが見た範囲でしか紐付かない (アプリ起動前に始まったプロセス、ドロップされた起動イベントは NULL)
- 例: `SELECT * FROM processes WHERE image_path LIKE '%\powershell.exe' ORDER BY id DESC LIMIT 20;`

### file.db スキーマ

| テーブル / ビュー | 内容 |
|---|---|
| `sessions` | process.db と同じ。加えて `app_dropped` (書き込みが追いつかずアプリ側で捨てた数) |
| `processes` | ファイルを操作したプロセス。`pid` + `start_time` で一意、`image_path`、`last_seen` |
| `paths` | パス文字列 (1 つにつき 1 行)。`file_events` は `path_id` / `new_path_id` で参照する |
| `volumes` | ボリュームのデバイス名とドライブ文字の対応 (`\Device\HarddiskVolume2` → `C:`)。起動時と 1 時間ごとに更新 |
| `file_events` | 1 操作 = 1 行。`op` 1=create / 2=write / 3=delete (flags bit5 なら削除の取り消し) / 4=rename / 5=set_basic (属性・タイムスタンプ) / 6=set_size / 7=hardlink / 8=set_security、`process_id` → `processes.id`、`file_ref` → `files.id`、`status` (負ならアクセス拒否などの失敗)、`chain_hash` |
| `files` | ファイル ID (`volume_serial` + 128 bit の `file_id`)。名前変更・移動・ハードリンクをしても同じ行を指す |
| `drop_stats` | ドライバの累計ドロップ数 (ファイル側) |
| `file_ops` (ビュー) | 時刻文字列・操作名・プロセス・パスを結合した読みやすい形。`dos_path` / `dos_new_path` で `C:\...` 形式も見られる。`file_key` (ボリュームシリアル:ファイル ID)、`mapped_write`、`set_created` などのタイムスタンプ列もある |

- 例 (同じファイルの全履歴を名前が変わっても追う):
  `SELECT time_utc, op, process, path, new_path FROM file_ops WHERE file_ref = (SELECT file_ref FROM file_ops WHERE path LIKE '%\report.docx' LIMIT 1) ORDER BY id;`
- set_basic の `info` は新しい属性 (0 は変更なし)、`set_*` 列は設定されたタイムスタンプ (FILETIME, 0 は変更なし)。
  set_size の `info` は新しいサイズ、set_security の `info` は SECURITY_INFORMATION (4 = DACL など)
- write の `mapped_write` は、そのハンドルで書き込み可能なメモリマップ (セクション) を作ったこと。マップ経由の書き込みは
  WriteFile を通らないので、回数・バイト数は 0 のことがある
- アクセス拒否された create の `path` は呼び出し元が渡した名前 (ボリュームのデバイス名を前に付けたもの、相対名ならそのまま)。
  正規化されていないので短い名前 (8.3) などが残ることがある (`flags & 128`)
- 別ボリュームへの移動は名前変更にならず、create + write + delete の組で表れる

- 例: `SELECT time_utc, op, process, dos_path FROM file_ops WHERE dos_path LIKE 'C:\Users\%' ORDER BY id DESC LIMIT 50;`
- パスはドライバから受け取った NT 形式 (`\Device\HarddiskVolume2\...`、UNC は `\Device\Mup\server\share\...`) のまま保存する。
  `dos_path` は今の `volumes` から作るので、対応の無いボリューム (シャドウコピーなど) は NULL
- write はハンドルを閉じた時に 1 行 (回数とバイト数の合計)。`del` などの削除は delete op ではなく
  create 行の `flags & 8` (delete-on-close) で表れることがある (`file_ops.delete_on_close`)
- `processes.source` 1 = ドライバの起動通知で知ったプロセス。この場合 `start_time` は process.db の起動行の `timestamp` と同じ値:
  ```sql
  ATTACH 'C:\ProgramData\xtrace\process.db' AS p;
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

> インストーラー版のドライバはシステム開始 (`start= system`)。開発用に `sc create` で作った場合は手動開始で、
> サービス XTraceSvc の開始時に依存関係で一緒に開始される。
> コンソールのアプリが `\\.\XTrace` を開いている間に `sc stop` すると `STOP_PENDING` になり、終了時にアンロードされる。
> XTraceSvc の実行中は依存関係により `sc stop XTrace` が拒否される (先にサービスを止める)。

### registry.db スキーマ

`C:\ProgramData\xtrace\registry.db`。file.db と同じく別ファイル・別スレッドで書く。

| テーブル/ビュー | 内容 |
|---|---|
| `reg_events` | 1 操作 1 行。`op` (1 create_key / 2 set_value / 3 delete_key / 4 delete_value / 5 rename_key)、`key_id`、`new_key_id` (rename_key の変更後のキー)、`value_name`、`value_type`、`data` (BLOB, 1MB で切り詰め)、`data_size` (元のサイズ)、`value` (文字列型はそのまま・MULTI_SZ は改行区切り、数値型は 10 進)、`old_value_type` / `old_data` / `old_data_size` / `old_value` (上書き・削除で消えた前の値)、`status`、`flags`、`chain_hash` |
| `keys` | キーの NT パス (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\<SID>\...`)。1 回だけ保存して id で参照 |
| `processes` | 操作したプロセス (file.db と同じ。`pid` + `start_time` で process.db の `process_events` と結合できる) |
| `sessions` / `drop_stats` | 実行ごとの記録とドロップ数 |
| `reg_ops` (ビュー) | `time_utc`、`op` 名、`process`、`key`、`value_type` 名などを結合して読みやすくしたもの |

- 記録するのは成功した操作と、アクセス拒否された操作 (`status` が負、`reg_ops.failed`)。
  キー作成は新規作成のみ (既存キーのオープンは含まない)。値の読み取りは記録しない
- 前と型・データがまったく同じ値の書き直しは `old_*` を空にして `unchanged` (flags bit9) を付ける (常駐サービスに多い。行と書いた値は残る)
- キーを削除すると、その直前にキーにあった値を 1 つずつ delete_value 行 (`with_key_delete` = 1、`old_*` に値) として残し、
  続けて delete_key 行を書く。1 キーあたり 1024 個・合計 4MB まで (超えたら `flags & 256`)
- 例 (ある値の変更履歴を前後の値つきで):
  `SELECT time_utc, op, process, old_value, value FROM reg_ops WHERE key LIKE '%\Run' AND value_name = 'X' ORDER BY id;`
- 保持期間 (既定 7 日)、バッチ書き込み、チェックポイントスレッド、領域の返却は file.db と同じ。
  加えて、キューに溜めるデータは合計 64MB まで (大きい値が続いた時のメモリ上限)

### image.db スキーマ

`C:\ProgramData\xtrace\image.db`。file.db と同じく別ファイル・別スレッドで書く。

| テーブル/ビュー | 内容 |
|---|---|
| `image_loads` | 1 読み込み 1 行。`process_id`、`image_id`、`base` (読み込んだアドレス)、`size`、`properties` (IMAGE_INFO.Properties: bit8 カーネル / bit11 別アーキテクチャ / bit12-15 署名レベル / bit16-18 署名の種類 / bit19 一部だけのマップ)、`flags` (bit0 パスの切り詰め / bit1 名前なし)、`chain_hash` |
| `images` | イメージのパス (OS が渡した名前のまま。`\Device\HarddiskVolume2\...` や `\SystemRoot\...`) と SHA-256 (読めなければ空文字)。同じパスでも中身が変われば別の行。v2: デジタル署名 `signer` (署名者)、`sign_status` (1 有効 / 2 署名はあるが信頼できない / 0 なし / -1 ファイルを開けない / NULL 未確認)、`sign_kind` (1 埋め込み / 2 カタログ)、`sign_error` (WinVerifyTrust の結果) |
| `processes` / `volumes` / `sessions` / `drop_stats` | file.db と同じ |
| `image_ops` (ビュー) | `time_utc`、`process`、`path`、`dos_path`、`sha256`、`signer`、`sign_status` (valid / untrusted / none / unreadable)、`sign_kind`、`kernel`、`signature` (unchecked / unsigned / authenticode / microsoft / windows など)、`signature_type` |

- カーネルのイメージ (ドライバ) は pid 0 で届くので System (pid 4) に紐付ける
- SHA-256 はサイズと更新時刻が同じならキャッシュを使う (process.db の実行ファイルのハッシュと同じ仕組み)
- デジタル署名はサービスが `WinVerifyTrust` で調べる。埋め込みの署名 (Authenticode) を先に見て、無ければ Windows のカタログ
  (`CryptCATAdmin*`、SHA-256 → SHA-1 の順) から探す。Windows 付属の DLL の多くはカタログ署名。失効は確かめない (ネットワークに出ないため)。
  署名者は署名に使った証明書のサブジェクトの表示名 (`Microsoft Windows`、`Microsoft Corporation` など)
- 署名の確認 (`WinVerifyTrust`) は時間がかかることがあるので、書き込みのスレッドとは別のスレッド (imagedb-signer) で行う。
  書き込みのスレッドは、同じ中身 (SHA-256) を前に調べた記録が DB にあればそれを入れ、無ければ NULL (未確認) で入れて
  署名のスレッドを起こす。署名のスレッドは未確認の行を調べ、32 件ずつ短いトランザクションで埋める。
  サービスの起動時と 10 分ごとにも未確認の行 (決められなかった行) を見直す。
  読み込みからすぐ消されたファイルは調べられず -1 になる
- 埋め込みの署名が無く、カタログも引けなかった時 (OS の終了中などで CryptSvc が止まっている。`CryptCATAdminEnumCatalogFromHash` が
  ERROR_NOT_FOUND 以外で失敗) は「なし」と決めず NULL (未確認) で入れ、上の調べ直しで埋める。同じファイルは 60 秒は調べ直さない
- Microsoft Store アプリ (`\Program Files\WindowsApps\...`) の DLL はファイル単体の署名もカタログも無いので「なし」になる
- 署名の列はハッシュチェーンに含めない (後から埋めるため)
- 例 (署名の無い DLL を読み込んだプロセス):
  `SELECT time_utc, process, coalesce(dos_path, path) FROM image_ops WHERE sign_status = 'none';`
- `signature` 列 (署名レベル) は OS が読み込み時に確かめた結果で、HVCI などが無い環境ではユーザーモードの DLL の多くが unchecked (0) になる

### network.db スキーマ

`C:\ProgramData\xtrace\network.db`。file.db と同じく別ファイル・別スレッドで書く。

| テーブル/ビュー | 内容 |
|---|---|
| `flows` | 通信の始まり 1 つ 1 行 (TCP は接続の確立、UDP などは最初のパケット)。`process_id`、`flow_id` (WFP のフローハンドル)、`ip_version`、`protocol` (6 TCP / 17 UDP / 1 ICMP / 58 ICMPv6 / GRE・ESP などそれ以外の IP のプロトコル番号も)、`direction` (0 このマシンから / 1 相手から)、`flags` (bit0 ループバック / bit1 PID なし / bit2 PID は WFP ではなく送信していたスレッドから。ping などの ICMP)、`local_addr` / `local_port` / `remote_addr` / `remote_port` (ポートの無いプロトコルは 0。ICMP / ICMPv6 は WFP の決まりで `local_port` に種類 (8 echo request など)、`remote_port` にコード)、`remote_name` (DNS の応答から付けた相手の名前)、`server_name` (最初の送信データの TLS SNI / HTTP Host)、`chain_hash` |
| `flow_data` | 通信の中身。`flow_ref` → `flows.id`、`direction` (0 送信 / 1 受信)、`offset` (その向きで何バイト目からか。TCP はストリーム上の位置)、`flags` (bit0 データグラム = 1 行 1 パケット / bit1 切り詰め)、`original_length`、`data` (BLOB)、`chain_hash` |
| `flow_ends` | 通信の終わり (WFP がフローを消した時)。`flow_ref`、`bytes_out` / `bytes_in` (TCP はストリーム、UDP などはペイロードのバイト数。保存の上限と関係なく全体)、`chain_hash` |
| `packets` | IP 層で取った本物のパケット 1 つ 1 行 (IP ヘッダから)。`flow_ref` (5 タプルで紐付けた `flows.id`。紐付かなければ NULL)、`direction` (0 送信 / 1 受信)、`ip_version`、`protocol`、`local_addr` / `local_port` / `remote_addr` / `remote_port` (パケットから読んだもの)、`flags` (bit1 切り詰め / bit3 IP ヘッダなし / bit4 ICMP のエラーで、中の元のパケットから紐付けた)、`original_length`、`data` (BLOB)、`chain_hash` |
| `dns_messages` | DNS の応答 1 つ 1 行 (dig の 1 回分)。`source` (1 取った通信の中の応答、`flow_ref` はその通信 / 2 xtrace が自分で問い合わせた)、`server`、`qname`、`qtype`、`rcode` (0 NOERROR / 3 NXDOMAIN など)、`flags`、`raw` (応答そのまま)、`chain_hash` |
| `dns_records` | 応答のレコード。`message_ref` → `dns_messages.id`、`section` (1 ANSWER / 2 AUTHORITY / 3 ADDITIONAL)、`name`、`type`、`ttl`、`data` (dig と同じような書き方)、`chain_hash` |
| `ip_owners` | IP アドレスの持ち主 (RDAP)。`addr`、`url`、`status` (HTTP、0 は通信できなかった)、`handle`、`name`、`org`、`country`、`cidr`、`start_addr` / `end_addr`、`asn` (ARIN の拡張がある時だけ)、`raw` (JSON。個人情報を除いたもの。エラーなら先頭 300 文字)、`chain_hash` |
| `tls_handshakes` | サーバーの ServerHello。`flow_ref`、`version` (0x0303 TLS 1.2 / 0x0304 TLS 1.3)、`cipher`、`cert_count`、`chain_hash` |
| `tls_certs` | サーバーの証明書 (TLS 1.2 以前)。`flow_ref`、`depth` (0 がサーバー)、`subject`、`issuer`、`serial`、`not_before` / `not_after`、`san`、`sha256`、`der`、`chain_hash` |
| `dns_queries` | 名前解決 1 回 1 行。`process_id` (名前解決を呼んだアプリ)、`name`、`qtype` (1 A / 28 AAAA / 65 HTTPS など)、`status` (0 成功 / 9003 名前なし / 1460 タイムアウトなど)、`addresses` (応答の IP、カンマ区切り)、`results` (CNAME を含む OS の結果の文字列)、`chain_hash` |
| `processes` / `sessions` / `drop_stats` | file.db と同じ |
| `net_flows` (ビュー) | `time_utc`、`pid`、`process`、`protocol` 名、`direction` (out / in)、アドレス・ポート、`remote_name`、`server_name`、`loopback`、終わりの `ended_at` / `bytes_out` / `bytes_in` |
| `net_dns` (ビュー) | `time_utc`、`pid`、`process`、`name`、`qtype` 名、`status`、`addresses`、`results` |

- 例 (どのプロセスがどの名前・IP につないだか):
  `SELECT time_utc, pid, process, protocol, coalesce(server_name, remote_name) AS name, remote_addr, remote_port FROM net_flows ORDER BY id DESC LIMIT 50;`
- 例 (ある通信で送った HTTP のリクエスト): `SELECT CAST(data AS TEXT) FROM flow_data WHERE flow_ref = 12 AND direction = 0 ORDER BY offset;`
- 通信のプロセスはドライバ (WFP) が渡す PID。DNS の問い合わせは Dnscache サービス (svchost) が送るので、パケットからはアプリが
  分からない。そのため DNS-Client の ETW イベント 3008 (問い合わせ完了。名前解決を呼んだプロセスで記録される) を
  リアルタイムの ETW セッション `xtrace-dns` で受け取り、どのアプリがどの名前を引いたかを `dns_queries` に入れる
- 通信は 3 秒待ってから書き、その間に届いた DNS の応答のアドレスと突き合わせて `remote_name` を付ける
  (同じプロセスの問い合わせを優先。名前は 24 時間・10 万アドレスまで覚える)。同じ間に最初の送信データが届けば SNI / Host も入れる
- 中身は 1 通信・片方向あたり `--net-capture-bytes` (既定 1MiB) まで。それより後は保存しないが、`flow_ends` のバイト数は全体
- パケットは 5 秒待ってから書く (TCP の SYN は通信の始まり (ALE) より先に来るので、通信の行が先に書かれるように)。
  紐付けは (プロトコル, ローカル IP・ポート, 相手 IP・ポート) で、ICMP などポートの無いプロトコルはアドレスだけで見る。
  同じ相手にポートの無い通信が何本もある時 (ping は 1 回ごと、tracert は 1 発ごとに WFP の通信になる) は、始まりの時刻が
  パケットに一番近い通信に付ける。ICMP の echo の応答は、要求と同じ識別子・番号の要求を付けた通信に付ける。
  ICMP のエラー (届かない・TTL 切れなど) は中に入っている元のパケットで元の通信 (TCP / UDP / ICMP) に紐付け、
  `flags` の bit4 を立てる。元が echo の要求なら識別子・番号で、どの 1 発へのエラーかまで分かる
  (tracert の各ホップの TTL 切れは、それを起こした echo request の通信に付く)。
  紐付いた通信は片方向のペイロードが `--net-capture-bytes` に達するまで全部、それ以降と紐付かないパケット
  (サービスの起動前からの接続、確立しなかった接続の SYN など) は IP・TCP/UDP のヘッダだけ保存する (bit1 切り詰め)
- 例 (ある通信の TCP のフラグを順に): `SELECT direction, original_length, hex(substr(data, 34, 1)) FROM packets WHERE flow_ref = 12 ORDER BY id;` (IPv4)
- ポートの無いプロトコル (ICMP / ICMPv6 / GRE / ESP / 生ソケットなど) も通信として記録する。ping.exe などの ICMP
  (IcmpSendEcho) は WFP が渡す PID が System (PID 4) になるが、送信はアプリのスレッドのまま TCP/IP に入る (ETW の TCPIP の
  「ICMP: Sendmessage」もアプリの PID で出る)。そのためドライバは、外向きの ICMP / ICMPv6 で PID が System の時、DPC の中で
  なければ今のスレッドのプロセスを使い、`flows.flags` の bit2 を立てる (ping.exe・tracert.exe・.NET の Ping で確認)。
  相手から来た echo request に Windows が返事をする分などは System のまま。生ソケットで送ったものは元から送ったプロセス。ICMP の通信の終わりは
  WFP がフローを消す約 1 分後。ビューアの通信の表は ICMP の種類 (echo request など) を出し、返ってきた ICMP のエラーを
  「⚠ ICMP 送り元: 種類」で出す。
  例 (TTL 切れなどのエラーとその元の通信): `SELECT p.id, f.protocol, f.remote_addr, hex(substr(p.data, 13, 4)) AS from_ip, hex(substr(p.data, 21, 1)) AS type FROM packets p JOIN net_flows f ON f.id = p.flow_ref WHERE p.flags & 16 ORDER BY p.id DESC;` (IPv4)
- 相手の詳しい情報: (1) UDP 53 番の通信の受信データを DNS の応答として読み、`dns_messages` / `dns_records` に入れる
  (Dnscache などが実際に受け取った答え。xtrace 自身の問い合わせは除く)。(2) 名前・アドレスの付いた新しい通信の相手を
  別スレッドで調べる: 名前は A / AAAA / MX / TXT / SOA (SOA の持ち主を zone として NS も)、アドレスは PTR を、
  このマシンの DNS サーバー (GetAdaptersAddresses) に直接 UDP で問い合わせ (切り詰められたら TCP)、同じ相手は 24 時間調べ直さない。
  グローバルなアドレスは RDAP (WinHTTP) で持ち主を調べ、7 日・分かった範囲の中は調べ直さない。問い合わせ先は
  IANA の一覧 (RFC 9224、data.iana.org/rdap/ipv4.json・ipv6.json。IANA の指定 (max-age=86400) に合わせ 24 時間ごとに読み直す) でアドレスを持つ RIR
  (ARIN / RIPE NCC / APNIC / LACNIC / AFRINIC) の RDAP。このマシンのサービスと、開いているすべてのビューアの合計で
  2 秒に 1 回、24 時間に 500 回まで (うちビューアから 100 回まで。RIPE NCC は個人情報を含む応答を 1 つの IP から
  1 日 1,000 件までにしている)。429 / 403 が返ったら、このマシンからの問い合わせを 1 時間止める。回数・間隔・停止は
  `C:\ProgramData\xtrace\rdap-usage.txt` を鍵を掛けて読み書きして共有し、書けなければ問い合わせない。
  上限に達した時と止めた時は、サービスのログに書き、ログオンしているユーザーの画面にメッセージボックスを出す (WTSSendMessage)。保存する `raw` はネットワークの項目と
  組織 (vCard の kind が org) の名前だけで、担当者の名前・メール・電話・住所や自由記述 (remarks / notices) は捨てる。
  (3) 外向きの TCP の受信の先頭からサーバーの TLS のハンドシェイクを読み、
  バージョン・暗号スイートと、TLS 1.2 以前なら証明書のチェーン (subject / issuer / 期限 / SAN / SHA-256) を入れる
  (TLS 1.3 は証明書が暗号化されているので読めない)
- 例 (ある IP アドレスを答えに持つ名前): `SELECT DISTINCT m.qname FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref WHERE r.data = '93.184.215.14';`
- TLS (HTTPS など) の中身は暗号化されたまま保存する (復号しない)。SNI は暗号化前の ClientHello から取る
- 保持期間 (既定 7 日) で `flows` / `flow_data` / `flow_ends` / `dns_queries` / `packets` と相手の情報の表を消す
- `--export-pcap` とビューアの書き出しは、`packets` に本物のパケットがある通信はそれをそのまま書く
  (本物のハンドシェイク・シーケンス番号・オプション・TTL など。送信の TCP / UDP のチェックサムは NIC のオフロードで未計算の
  ことがあり、Wireshark で誤りと出ることがある)。本物が無い通信は IP / TCP / UDP のヘッダを記録から作って pcapng (LINKTYPE_RAW、時刻は 100ns 単位) にする。
  TCP は始まりに 3 ウェイハンドシェイク、終わりが分かれば FIN を足し、シーケンス番号はストリーム上の位置。
  保存の上限で切れた所は Wireshark で「前のセグメントが無い」と出る。各通信の最初のパケットのコメントに
  `xtrace flow #<flows.id> pid=<pid> <実行ファイル> remote=<DNS の名前> server_name=<SNI>` を入れる
  (Wireshark の `frame.comment contains "powershell"` で絞れる)。作ったパケットの MAC アドレス・IP の ID や TTL・TCP のオプションやウィンドウは本物ではない

### hash.db スキーマ

`C:\ProgramData\xtrace\hash.db`。他の DB と同じく別ファイル・別スレッドで書く。

| 表 | 中身 |
|---|---|
| `file_hashes` | ハッシュの履歴。中身・サイズが変わった時だけ行を足し、行は書き換えない (ハッシュチェーン付き)。`kind`: 1 scan (初回の全件) / 2 offline (起動時に見つけた変化・新しいファイル) / 3 write (作成・書き換え) / 4 rename / 5 link (ハードリンク) / 6 delete / 7 missing (起動時に無くなっていた) / 8 linked (ハードリンクの別の名前から書き換えられた)。`path_id`・`old_path_id` (rename / link の元、linked では書き換えに使われた名前)・`size`・`mtime` (最終書き込み時刻)・`sha256` (小文字の 16 進)・`error` (読めなかった時の Win32 エラー、-1 はクラウドのファイル・-3 はアプリ実行エイリアスなので読まなかった)・`pid` と `event_time` (きっかけの操作。file.db の `file_events` と時刻で突き合わせられる) |
| `current_files` | 今あるファイルの最新の状態 (サイズ・時刻・SHA-256・確かめた時刻)。v2: ファイルの実体 `volume_serial` + `file_index` (GetFileInformationByHandle) とハードリンクの数 `links`。起動時の差分の確認に使い、保持期間では消さない |
| `paths` | NT パス (大文字・小文字を区別しない) |
| `scans` | ボリュームごとのスキャンの記録 (見た数・計算した数・読めなかった数・無くなっていた数・最後まで終わったか) |
| `volumes` | デバイス名とドライブ文字 (file.db と同じ) |
| `journals` | v3: ボリュームごとの変更ジャーナルの ID (`journal_id`) と、反映し終えた位置 (`next_usn`)。次の起動ではここから読む |

ビュー `hashes` (履歴に種類の名前・パス・`dos_path`・`dos_old_path` を付けたもの) と `current_hashes` (今の状態)。

- 対象は固定ドライブ (`GetDriveTypeW` が DRIVE_FIXED) のすべてのファイル。USB やネットワークドライブ、
  `C:\ProgramData\xtrace` (DB 自身) は外す。ジャンクションとシンボリックリンクはたどらない
- スキャン: サービスが起動して 60 秒後に始め、CPU と I/O の優先度を下げて (THREAD_MODE_BACKGROUND_BEGIN) 歩く。
  `current_files` とサイズ・最終書き込み時刻が同じファイルは計算しない。初回 (そのボリュームで最後まで終わったスキャンが無い) は
  `kind` = 1、2 回目以降は止まっていた間の変化として 2 (新しい・変わった) と 7 (無くなった)
- リアルタイム: ドライバのファイル操作のうち、作成 (新規・上書き)・書き込み (ハンドルを閉じた時)・サイズの変更・
  削除の指定・名前の変更・ハードリンクを受け取る。同じファイルへの操作が 2 秒止まったら (続いていても最初から 60 秒で) 確かめて計算する。
  削除は実際に消えたかを確かめてから記録する (取り消せるため)。同じ中身で書き直しただけなら履歴の行は足さない
- 名前の変更は、新しいパスの行 (`kind` = 4、`old_path_id` に元のパス) を別に足す。元のパスの行は履歴にそのまま残る。
  フォルダの名前の変更は、その下のファイルすべてに行を足す
- ハードリンク (WinSxS と System32 など、同じ実体に名前が複数あるもの) は 1 回だけ読む。読んだファイルの実体
  (ボリュームのシリアル + ファイル番号) とサイズ・時刻・SHA-256 を覚えておき、同じ実体で同じサイズ・時刻の別の名前は読まずに同じ値を使う。
  スキャンでは `links` が 2 以上の行だけ、ディレクトリの一覧ではなくファイル自身の時刻で比べる (別の名前からの書き込みは一覧に出ないため)。
  実体の分からない行 (前に読めなかったもの) は、属性を読む権利だけで開いて実体を聞き、中身が変わっていなければ読まずに実体だけ埋める
- ハードリンクの 1 つの名前で書き換えると、`current_files` で同じ実体を持つ他の名前にも `kind` = 8 の行 (`old_path_id` に書き換えた名前) を足す
- 読むときは SeBackupPrivilege と FILE_FLAG_BACKUP_SEMANTICS で ACL に関係なく開き、共有は読み・書き・削除をすべて許す。
  使用中で開けない (共有違反 32 など) ものは `error` に入れる。クラウドのプレースホルダー (OneDrive など、読むとダウンロードが
  始まるもの) は読まない (-1)。アプリ実行エイリアス (`WindowsApps` の `winget.exe` などの 0 バイトの再解析ポイント。開くと
  1920 になる) も失敗ではなく読まなかった扱い (-3) にする
- VM で読めなかったもの (失敗 81 件): 共有違反 32 が 59 件 (レジストリのハイブ `config\SYSTEM`・`SAM` などとその `.LOG1/2`、
  ユーザーの `NTUSER.DAT`、検索・WebCache・catroot2 の ESE の DB、`pagefile.sys`・`hiberfil.sys`)、1920 が 18 件 (アプリ実行エイリアス。
  上の -3 にした)、アクセス拒否 5 が 4 件 (`System Volume Information` のシャドウコピーと `$TxfLog`)。
  32 と 5 は OS が排他で使っているもので、ボリュームシャドウを使わないと読めない (中身も常に変わる) ので失敗のままにしている
- スキャンとリアルタイムの計算が重なったときは、確かめ始めた時刻の新しい方を残す (`current_files.updated_at`)
- 変更ジャーナル (NTFS の USN ジャーナル): サービスが止まっていた間 (ドライバも止まっていた間を含む) の変更は、起動してすぐ
  `journals` に保存した位置から今までのジャーナルを読んで反映する。ジャーナルにはファイル番号で、中身の書き換え・作成・削除・
  名前の変更・ハードリンクが残っている (属性・時刻・ACL だけの変更は読まない)。変わったファイル番号ごとに今のパスを
  `OpenFileById` + `GetFinalPathNameByHandleW` で求めて計算し直し (`kind` = 2、`event_time` にジャーナルの時刻、`pid` は無い)、
  `current_files` の同じ実体の名前が消えていれば `kind` = 7、別の名前で見つかれば名前の変更 (`kind` = 4) にする。
  フォルダの名前の変更は、今のパスから新しい変更の順に当時のパスへ戻して求め、古い順に写す。
  書き換えたのに最終書き込み時刻を戻したファイルも、ジャーナルに書き込みが残るので見つかる
- 動いている間は読んだ位置を 60 秒ごとに聞き、2 回前の位置を保存する (リアルタイムの計算が待っている分を飛ばさないため)。
  初めての時はその時点の位置から始める。ジャーナルが作り直されていた・古い分が上書きで消えていた・読めなかった・
  NTFS ではない時は、ログに出して全件スキャンに任せる
- 動いている間にファイル操作を取りこぼした時 (ドライバのリングがあふれた・計算スレッドへの送り口がいっぱいだった) は、
  次の 60 秒ごとの確認で、最後に保存した位置 (1〜3 分前) から今までのジャーナルを読み直して同じように反映する。
  VM で、サービスを一時停止して 2 万ファイルを書き、ドライバに 27,600 件を落とさせたところ、14 秒後の読み直し (12 秒) で
  2 万件すべてが記録された (リアルタイム 6,514 件、ジャーナルから 13,486 件)
- 止まっていた間の変更は、ジャーナルにも誰が変えたかが無いので `pid` は分からない (ドライバが動いていてサービスだけ
  止まっていた間の操作は、ドライバのリングに残っていれば `pid` 付きで記録される)
- 全件スキャンも起動のたびに今までどおり回す (ジャーナルを書かない環境、例えば別の OS からの書き換えを拾うため)。
  両方で同じ変更を見つけても、中身が同じなら履歴の行は足さない
- 計算中のファイルを他のプロセスが共有なしで開こうとすると、計算が終わるまで共有違反になる (ウイルス対策ソフトと同じ問題)。
  大きいファイルほど時間がかかる
- 例 (ある SHA-256 のファイルが今どこにあるか): `SELECT dos_path FROM current_hashes WHERE sha256 = '...';`
- 例 (あるファイルの中身の移り変わり): `SELECT time_utc, kind, sha256, pid FROM hashes WHERE dos_path = 'C:\work\a.txt' OR dos_old_path = 'C:\work\a.txt';`

### 改ざん検出 (ハッシュチェーン)

- `process_events` / `file_events` / `reg_events` / `image_loads` / `flows` / `flow_data` / `flow_ends` / `dns_queries` / `file_hashes` の各行に `chain_hash = SHA-256(前の行の chain_hash || 行の内容)` を持たせる。
  行の内容は id ではなく解決済みの値 (パス文字列、プロセスの pid・開始時刻・イメージパスなど) なので、
  `paths` / `keys` / `processes` 側を書き換えても検出できる
- `xtrace-svc --verify` ですべての DB を検証する。値の書き換え・途中の行の削除・参照先の書き換えは `BROKEN` (終了コード 1)。
  `--no-file-db` などで外した DB は確かめない
- サービスも自分で確かめる: 起動 10 分後と、その後 24 時間ごとに全 DB を読み取り専用・低い優先度で検証し、
  ログに `chain check: N OK, N BROKEN, N unreadable (...)` を出す。壊れていた表は `warning: hash chain BROKEN in <DB> (<表>) at id N: ...`。
  止める時に検証中なら中断する。VM では起動 10 分後に 15 のチェーン・1148 万行を 185 秒で確かめ、すべて OK だった
- ビューアの左端の「改ざんの検出」(🛡) で、開いているフォルダの DB を確かめて表ごとに 一致 / 壊れている (id と理由) /
  確かめられない を出す。確かめ方をサービスと同じにするため、同じフォルダの `xtrace-svc.exe --verify` を別プロセスで動かし、
  フォルダに無い DB は `--no-*-db` で外す
- 保持期間で消すときは id の小さい順に消し、最後に消した行のハッシュを `chain_state` に残してそこから検証する
- 末尾の行をまとめて消されるとチェーンだけでは分からないので、各チェーンの先頭 (最新の id とハッシュ) を
  1 時間ごとと停止時にログ (`chain head id=... hash=...`) に出す。`--verify` の `head` と照合する
- 各チェーンは表の最初の行から始まる (`chain_state` の最初のアンカーは id 0)。`after id N` の N は保持期間で消した最後の行
- DB を書き換えられる管理者がハッシュを計算し直せば通ってしまう (鍵を使わない)。ログも同じマシンにある。
  そこで各チェーンの先頭を VM の外に控える: ホストの `.\scripts\chain-anchor.ps1` が VM で `xtrace-svc --chain-heads`
  (`HEAD <表> <id> <ハッシュ>`) を実行し、`%USERPROFILE%\.xtrace\anchors\<VM>.txt` に足していく。
  `-Register [-IntervalMinutes 60]` でホストのタスクスケジューラに定期実行を登録する (ログオン中だけ・今のユーザーで動く。
  失敗は `<VM>.err.txt` に残す)。`-Unregister` で消す。
  `.\scripts\chain-anchor.ps1 -Check` はそれを VM に送って `xtrace-svc --verify --anchors <ファイル>` を実行し、
  控えた id の行が今も同じハッシュかを確かめる。チェーンは前の行をすべて含むので、一致すればその行までは控えた時のまま。
  行が無ければ「末尾を消したか古い DB に戻した」、ハッシュが違えば「書き換えてチェーンを計算し直した」として BROKEN (終了コード 1)。
  保持期間で消えた行の控えは数えるだけ。控えた後に足された行は守れない (次の控えまで)
- VM で試した結果: 15 のチェーンの控えが一致した。process.db のコピーの末尾 1000 行を消すと、チェーンだけの検証は OK のままだが、
  控えとの照合は BROKEN (控えた id 45079 が無い) になった。書き換えてチェーンを計算し直す場合はホストのテストで確かめた

### ドライバの仕様メモ

- キューは 1024 件 (1 件 5272 バイト, ページプール ~5MB)。あふれたら最古を捨て、`dropped_total` に累計を返す
- ロックは KGUARDED_MUTEX (PASSIVE_LEVEL のまま)。ImageFileName 等がページ可能メモリにあり得るため
- デバイスは `IoCreateDeviceSecure` で SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`。非管理者・非昇格の管理者は開けない
- ミニフィルタとしても登録する (`FltRegisterFilter`)。アンロードは Filter Manager 経由 (`filter_unload`) で、`sc stop XTrace` か `fltmc unload XTrace`
- インスタンス設定 (Altitude 385217, 全ボリューム) は INF でサービスキーの `Instances` と `Parameters\Instances` の両方に書く
  (Windows 11 24H2 より前は前者しか読まない)。そのため `infverif /w` は ERROR 1323 になるが、`/v` は通る
- 守っている間 (`protect::enforcing`) は `filter_unload` が FLTFL_FILTER_UNLOAD_MANDATORY でない限り STATUS_FLT_DO_NOT_DETACH を返す。
  InstanceQueryTeardown を登録していないので `fltmc detach` も断られる。解除中なら `fltmc unload` はサービスが接続中でも外せ、
  サービスは読み取りエラーで異常終了する
- 守りの IOCTL: GET_CHALLENGE (状態と新しい nonce)、UNLOCK (nonce への Ed25519 署名、nonce は成否によらず 1 回で捨てる)、
  LOCK、GET_LOCK_STATE (状態だけ)。時刻は KeQueryUnbiasedInterruptTime (時計を戻されても延びない)。
  署名の確認は `xtrace-common` の `protect.rs` (ed25519-compact、no_std) で、ホストのテストと同じコードがカーネルで動く
- 守っている間、ほかの IOCTL は通知先を登録したハンドル (FILE_OBJECT) からだけ受け付ける
- ファイルの守り: pre-create で、書き込み系のアクセス・FILE_OPEN 以外の作成方法・削除時クローズのときだけ、呼び出し元の名前に
  "xtrace" か "~" を含む・相対で開く場合に正規化した名前を照会する (普段のオープンでは照会しない)。ファイル ID で開くものは
  post-create で名前を見て FltCancelFileOpen する。削除・名前変更・リンク・短い名前の変更は pre-set-info で元と行き先を照会する。
  `\ProgramData\xtrace` の下は、要求元 (`FltGetRequestorProcessId`) がサービスなら通す (サービスがまだつないでいない起動直後は
  `SeLocateProcessImageName` で exe のパスを見る)
- ファイルイベントは別リング 16384 件 (1 件 2136 バイト, ページプール ~35MB)。OS 起動からサービスがつながるまでの
  約 25 秒で約 9,200 件あり、4096 件ではあふれたため 4 倍にした。通知 Event はプロセス側と共用
- 作成/オープン: 成功したものだけ。ディレクトリは新規作成のみ、属性参照だけのオープン (READ_ATTRIBUTES 等) は除外
- 書き込み: ハンドルごとに post-write で成功分の回数・バイト数を数え、cleanup で 1 件にまとめる (ページング I/O は除外)
- 削除/名前変更: SetInformation (Disposition / Rename、Ex 含む) の成功時。名前変更は変更後パスも記録
- 接続中のサービス自身の操作は除外 (自分の DB 書き込みでループしないため)。パスはデバイス形式 (`\Device\HarddiskVolume2\...`)
- イメージの読み込みは `PsSetLoadImageNotifyRoutineEx` (`PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE`、使えなければ従来の
  `PsSetLoadImageNotifyRoutine`)。別リング 16384 件 (1 件 1080 バイト, ページプール ~17MB)。通知はマップしたスレッドで呼ばれ、
  OS が内部のロックを握っているので、リングに積むだけにする (名前の照会やユーザー空間のメモリは触らない)
- レジストリは `CmRegisterCallbackEx` (Altitude 385217)。キーパスは NT 形式 (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\<SID>\...`) のまま
- キー作成は post-CreateKeyEx で Disposition が REG_CREATED_NEW_KEY のものだけ (既存キーのオープンは除外)。
  値の書き込み・値削除・キー削除は pre でレコードを組み立てて CallContext に置き、post で成功したものだけ積む
- 値の名前・データは呼び出し元 (ユーザーモード可) のメモリなので `MmCopyMemory` でコピーする。
  コピー先は非ページプール必須 (ページプールにしたら IRQL_NOT_LESS_OR_EQUAL で落ちた)。データは 1MB で切り詰め、元のサイズを残す
- レジストリのリングは可変長レコード (ヘッダ 64 バイト + キー + 値の名前 + データ + 前の値, 8 バイト境界) で 8MB (ページプール)。
  出力バッファが大きいので IOCTL は METHOD_OUT_DIRECT
- ファイル ID は post-create で `FltQueryInformationFile(FileIdInformation)`。属性/時刻・サイズ・ハードリンクは SetInformation
  (Basic / EndOfFile / Link・LinkEx)、ACL は IRP_MJ_SET_SECURITY。メモリマップは IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION で
  書き込み可能なページ保護 (PAGE_READWRITE 等) のセクション作成を見て、そのハンドルの write 行に印を付ける
- 前の値は pre で `ObOpenObjectByPointer` (カーネルハンドル, KEY_QUERY_VALUE) → `ZwQueryValueKey` / `ZwEnumerateValueKey` で読む。
  16MB を超える値は読まない
- `bool::then_some(x)` は条件が偽でも `x` を作ってから捨てる。Drop で解放する型 (プール・ハンドル) に使うと、
  空のまま作られた値が解放されて落ちる (値削除の post で 0x135 REGISTRY_FILTER_DRIVER_EXCEPTION になった)。
  そういう型には `then(|| ...)` を使い、Drop でも NULL を確かめる
- 通信は WFP のコールアウト (`FwpsCalloutRegister3` + BFE に `FwpmCalloutAdd0` / `FwpmFilterAdd0`、BFE が後から起動しても
  `FwpmBfeStateSubscribeChanges0` で登録する)。ALE_FLOW_ESTABLISHED V4/V6 で始まり (PID・5 タプル) を積み、
  `FwpsFlowAssociateContext0` でフローに文脈を付けて、TCP は STREAM V4/V6、それ以外は DATAGRAM_DATA V4/V6 のコールアウト
  (`FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW`) で中身を見る。すべて許可するだけで、パケットは変えない (`FWP_ACTION_CONTINUE`)
- STREAM は `FwpsCopyStreamDataToBuffer0` でコピー。DATAGRAM_DATA の NET_BUFFER は受信がデータの先頭、送信がトランスポート
  ヘッダの先頭から始まるので、送信は `transportHeaderSize` を飛ばす。どちらも DISPATCH_LEVEL で呼ばれるので非ページプール +
  スピンロック
- 通信の始まり・終わりは固定長リング 16384 件 (あふれたら古い方を捨てる)、中身は 8MB の可変長レコードのリング
  (`IOCTL_XTRACE_READ_NET_DATA`, METHOD_OUT_DIRECT。あふれたら新しい方を捨てて数える)。
  保存の上限 (`IOCTL_XTRACE_SET_NET_CONFIG`) を超えた分はドライバで捨てる
- 本物のパケットは INBOUND_IPPACKET / OUTBOUND_IPPACKET V4/V6 のコールアウト (フローに関係なくすべてのパケット) で、
  NET_BUFFER_LIST の中の NET_BUFFER を 1 つずつコピーする。送信は IP ヘッダから始まるが、受信はトランスポートヘッダから
  始まるので、メタデータの `ipHeaderSize` だけ前に戻って IP ヘッダから取る。IP ヘッダは前の MDL にあることがある
  (NetBIOS のブロードキャストなど) ので、NET_BUFFER の `MdlChain` の先頭から `DataOffset - ipHeaderSize` の位置を読む
  (戻れなければ bit3 を立てる)。
  この層には PID が無いので、通信への紐付けはサービスが 5 タプルで行う。16MB の可変長リング (`IOCTL_XTRACE_READ_NET_PACKETS`)。
  リングが半分を超えて埋まっている間は先頭 256 バイト (ヘッダ) だけ取る (bit1 切り詰め)。丸ごと取ると大きな転送
  (scp の 169MB で 12MB 分捨てた) であふれるため。サービスは 1 回に 4MB 以上読めたら待たずに読み直す。
  1GB の scp の往復 (約 167 万パケット) で捨てたパケットは 0 だった
- フローが消える時 (`flowDeleteFn`) に終わりと送受信のバイト数を積む。アンロードは残っているフローの文脈を
  `FwpsFlowRemoveContext0` で外してから、コールアウトの登録解除が通るまで待つ
- 起動直後は WFP (BFE) がまだ動いていないので、BFE が動き出した時にフィルタを登録する (それまでの通信は捕捉しない)。
  サービスがつながるまでの分はリングに溜まる

### テスト結果 (フェーズ 7, Win10 22H2 VM)

- Driver Verifier (`/standard`) 下でロード/アンロード 20 回、`cmd.exe` 3000 個を 8 並列で起動 (41 秒)
  → BSOD なし、6049 イベントをすべて記録、ドロップ 0、プール割り当て失敗 0、サービスのメモリ ~8MB
- `LOCAL SERVICE` から `\\.\XTrace` を開くとアクセス拒否 (os error 5)。DB・ログも読めない

### テスト結果 (F3/F4, Win10 22H2 VM)

- Set-Content / Add-Content / 64KB×16 書き込み / 名前変更 / 削除 / `del` (delete-on-close) がすべて期待どおりの件数・バイト数で出る
- Driver Verifier (`/standard`) 下で 4 並列のファイル作成・追記・名前変更・削除 6000 組 + `cmd.exe` 300 個 (34 秒)
  → BSOD なし、ファイルイベント 53709 件・プロセスイベント 669 件をドロップ 0 で受信、
  fltmc detach/attach と unload/load 5 回も問題なし、プール割り当て失敗 0、残りはリング 2 つ (ページ 14MB) のみ
- `--file-events` で 1 行ずつ表示するとそれ自体が遅く、上記負荷ではドロップする。件数だけ見るなら `--quiet`

### テスト結果 (F5, Win10 22H2 VM)

- サービス稼働中に同じ負荷 (19 秒): file.db に 52135 行を 61 バッチで保存、ドライバ・アプリともドロップ 0、
  サービスのメモリ 15MB。5.4 万行で file.db は約 9MB

### テスト結果 (F6, Win10 22H2 VM, 4 vCPU)

計測用の開発ツール (配布物には入らない): `cargo build --release -p xtrace-svc --examples`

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
- process.db との結合: ドライバの起動通知で知ったプロセス 373 件すべてが `process_events` の起動行と一致
- 停止時は溜まった分を書き終えるまで待つ (上記負荷の直後で 21 秒)

### テスト結果 (補強, Win10 22H2 VM)

- 名前変更 → 別フォルダへの移動 → ハードリンク → attrib +r/-r → 更新日時の変更 → 切り詰め → icacls が、
  すべて同じ `file_ref` (同じファイル ID) で記録された。メモリマップだけで書いたファイルは write 行に `mapped_write`、
  読み取り専用のマップは記録されない。削除の取り消しは delete と undelete の 2 行。拒否された書き込みは
  `\Device\HarddiskVolume2\...` のパスと status 0xC0000022 で残った
- レジストリ: 上書きで前の値 (DWORD 1 → 2)、値削除で消えた値 ("before")、`RegRenameKey` で Old → New、
  キー削除で中の 2 つの値 (with key)、SetValue を拒否したキーへの `reg add` が 0xC0000022 で記録された
- v3 の file.db、v1 の registry.db は起動時に移行され、既存の行は残った
- `--verify`: 3 つとも OK。reg_events の値の書き換え、file.db の `paths` (参照先) の書き換え、
  reg_events の途中 1 行の削除がそれぞれ BROKEN として該当 id で報告され、元に戻すと OK に戻った

### テスト結果 (R5: Driver Verifier, Win10 22H2 VM)

- `verifier /standard /driver xtrace_driver.sys` (Special pool, IRQL checking, Pool tracking, I/O verification,
  Deadlock detection, DDI compliance など) で、ファイル 4 並列 (作成・名前変更・ハードリンク・属性・時刻・切り詰め・削除)、
  レジストリ 2 並列 (上書き・値削除・200KB の値・キー名変更・値つきキー削除)、メモリマップ書き込み、削除の取り消し、
  アクセス拒否、その後アンロード/ロード 5 回
- 1 回目は 0xC4/0xE3 (Zw API にユーザーモードのアドレス) で停止。既定値 (名前が空) の前の値を読むとき、
  空スライスのダミーポインタ (0x2) を `UNICODE_STRING.Buffer` に入れていた。NULL にして解消
- 2 回目は違反なし。ファイル 5.4 万・レジストリ 6.5 千件を記録しドロップ 0、`--verify` は 3 つとも OK。
  プール割り当て 164 万回で失敗 0、アンロード後に残る非ページプールは 0 (ページプールの 3 件 22MB は読み込み中のリング)

### テスト結果 (R6: 負荷・オーバーヘッド・長時間, Win10 22H2 VM, 4 vCPU / 12GB)

`fsbench` (ファイル) と `regbench` (レジストリ, `crates/xtrace-svc/examples`) を、ドライバをアンロードした状態 (OFF) と
サービス稼働中 (ON) で交互に 2 回ずつ:

| 項目 | OFF | ON |
|---|---|---|
| ファイル 1 組 (作成+書き込み 3 回・追記・名前変更・読み込み・削除) | 319 / 350 組/秒 | 253 / 296 組/秒 (約 15～20% 減) |
| ファイルのメタデータ (属性・更新日時・切り詰め・ハードリンク) | 1242 / 961 組/秒 | 1430 / 640 組/秒 (ばらつきが大きく差は不明) |
| プロセス起動 (`cmd /c exit`) | 8.3 ms | 8.7 ms |
| レジストリ 1 組 (キー作成・上書き 2 回・文字列・4KB・値削除・値つきキー削除 = 書き込み系 7 操作) | 66 / 52 µs | 166 / 168 µs (1 操作あたり約 +15 µs) |
| レジストリの読み取り (`RegQueryValueEx`) | 2.8 µs | 2.9 µs (記録しないので影響なし) |

- レジストリの書き込みが遅くなるのは、前の値を読む (`ZwQueryValueKey`) のとキー名の取得、キー削除時の値の列挙のため
- 何もしていない時のバックグラウンド量 (5 分): レジストリ 毎分約 440 行 (ほぼ svchost の配信の最適化)、ファイル 毎分約 340 行。
  svchost の上書きの 98% は同じ値の書き直しだったため、前の値と同じなら `old_*` を保存せず `unchanged` (flags bit9) だけ付ける
- 30 分の長時間テスト (ファイル・レジストリの普段使い相当の負荷 + 5 分ごとに fsbench/regbench のバースト):
  ドロップ 0、`--verify` は 3 つとも OK。サービスのメモリはバーストのたびに増えて 2 回目以降 108MB で頭打ち、ハンドルは 96～109 で一定、
  CPU は 30 分で 69 秒 (バースト込み、1 コアの約 4%)。ドライバのページプールは 22MB (リング) で一定、
  非ページプールは 1.6KB → 10KB 前後 (開いているハンドルのコンテキスト、増減あり)。
  file.db の WAL は 64MB で頭打ち。バースト中のファイル操作は 136 組/秒 (普段の負荷と DB 書き込みが重なるため)
- 何もしない 40 分 (ログオンなし):
  - 非ページプール (プールタグ `PLog`、今の `XTrc`): 2000 ハンドルを開いた間は 2069 件まで増え、閉じてから 8 分で 70 件 (約 10KB) に戻った。
    その後 30 分以上 70～72 件で横ばいで、リークはない
  - DB の増え方: registry.db 毎分 345 行・74KB、file.db 毎分 235 行・34KB、process.db 毎分 17 行。
    保持期間 7 日で registry.db 約 0.74GB、file.db 約 0.34GB

### テスト結果 (コードレビューの修正, Win10 22H2 VM)

- 修正した点:
  - キー削除時の値の記録で、連結したレコードを再帰で確定していた。カーネルスタックのあふれを避けるためループに変更
  - スナップショットで読めなかった値があれば、`flags & 256` (途中まで) を付ける
  - 遅延書き込みによる EOF の更新 (`AdvanceOnly`) は記録しない
  - 保持期間の削除で、最新の 1 行は必ず残す。全部消すと次の id がチェーンの基点より小さくなり、検査から漏れるため
  - 保持期間の削除後とバッチ失敗後は、プロセス・キー・パスのキャッシュの id を捨てる。
    消えた行を指したままだと外部キー違反で以後のバッチがすべて失敗するため
- 値の多いキーの削除:
  - 値 1000 個 + 70KB の値 1 個: 1001 個すべてが delete_value (with key) で記録された
  - 値 1100 個: 上限の 1024 個で止まり、delete_key 行に `flags & 256` が付いた
  - どちらも BSOD なし。直後の `--verify` は 3 つとも OK

### テスト結果 (I1: イメージの読み込み, Win10 22H2 VM)

- インストーラーで上書きすると、再起動なしでドライバがプロトコル v6 に入れ替わり、image.db が作られた
- `powershell -Command exit` を 40 個と `cmd /c ver` を 40 回: 12 秒で 4,931 件 (イメージ 111 種類、プロセス 148)、
  ドライバ・アプリとも取りこぼし 0。SHA-256 が取れなかったイメージ 0
- 署名レベルは windows (12) と unchecked (0) がほぼ半々。`--verify` は 4 つの DB とも OK
- ビューアでコピーした DB を開き、powershell.exe の「DLL」タブに 93 個 (powershell.exe → ntdll.dll → kernel32.dll …) が出た

### テスト結果 (I2: デジタル署名, Win10 22H2 VM)

- v1 の image.db が v2 に移行され、前から記録していたイメージ 165 件も起動時に調べて埋まった
- イメージ 551 件: Microsoft Windows 481、Microsoft Corporation 31、XTrace Test Cert 2 (VM はテスト証明書を信頼している) など。
  署名なし 26 (.NET のネイティブイメージ `*.ni.dll`、xtrace-svc.exe など)、ファイルを開けない 6 (DISM が一時フォルダに置いて消した DLL)
- 新しいイメージ 380 件の署名確認を含むバッチの書き込みは合計 27 秒 (最大 15 秒)。キューは 50,000 件あるので取りこぼしは 0

### テスト結果 (I1/I2: 再起動, Win10 22H2 VM)

- 起動 4 秒後からイメージの読み込みを記録 (サービスがつながるのは 31 秒後。それまではドライバのリングに溜まる)。
  起動から 5,139 件 (カーネル 100 件)、取りこぼしはドライバ・アプリとも全 DB で 0。`--verify` は 4 つの DB とも OK
- カーネルのドライバ 100 件は Microsoft Windows 96、Microsoft Windows Hardware Compatibility Publisher 4
- 問題: OS の終了中に読み込まれた System32 の DLL 3 件 (UIAutomationCore.dll など、本当はカタログ署名) が「なし」になっていた。
  終了中は CryptSvc が止まりカタログを引けないため。→ スキーマ v3 で修正し、移行時に調べ直して 3 件とも Microsoft Windows になった
- CryptSvc を止めて未記録の DLL (aadjcsp.dll) を読み込むと NULL (未確認) で入り、CryptSvc を戻してサービスを起動すると
  Microsoft Windows (カタログ) で埋まった
- 再起動直後 (Windows が忙しい時) は署名確認を含むバッチの書き込みが合計 119 秒 (最大 43 秒、9 分間で 504 件) かかった。
  取りこぼしは 0 だが、もっと重い時はキュー (50,000 件) があふれる恐れがある。→ 署名の確認を別スレッドに移した。
  未記録の System32 の DLL 400 件を 13 秒で読み込むと、署名は読み込みが終わって 4 秒で全部埋まった。
  書き込みは合計 10.9 秒・最大 3.5 秒で、残りはほぼ SHA-256 の計算 (502 件。ハッシュチェーンに入るので書き込みのスレッドで行う)
- サービスが停止の要求にすぐ「停止中」を返していなかったため、`Stop-Service` / `Restart-Service` が「停止できない」で
  失敗していた (実際には止まっていた)。→ 停止の要求を受けたら STOP_PENDING (目安 30 秒) を返すようにした。`Restart-Service` は 4.8 秒で終わる
- 署名を別スレッドにした後の再起動: 起動 4 秒後から記録、起動から 9 分でイメージ 5,475 件 (カーネル 100 件)、取りこぼしは全 DB で 0。
  新しいイメージは無く署名の確認は 0 件だったが、書き込みは images 最大 23 秒 (合計 67 秒、SHA-256 の計算 862 件を含む)、
  file 最大 17 秒、registry 最大 7 秒かかった。署名と関係なく、起動直後はディスクが混んで全部の DB の書き込みが遅い
- 1 秒以上かかった書き込みと保持期間の処理は、内訳をログに出す (`<db>: slow batch 9628ms rows=1000 (prepare=0ms insert=9460ms commit=167ms)`)。
  再起動して取った内訳 (VM のディスクは QEMU の ATA で、何もしていない時でも書き込みに 10〜70 ms):
  - 遅いのはサービスがつながってから約 75 秒だけ (起動からサービスがつながるまでにドライバに溜まった分を 1,000 件ずつ書く間)
  - file / registry は `insert` がほぼ全部 (file 最大 21 秒、registry 最大 6.6 秒)。再起動で OS のキャッシュが空になり、
    大きな DB (registry.db 368MB、file.db 196MB) の索引をディスクから読み直しているため。コミットは速い
  - images は SHA-256 の計算がほぼ全部 (1,000 件で 18 秒)。ハッシュのキャッシュはメモリだけなので、起動のたびに読み込まれた
    DLL を全部読み直している。→ メモリのキャッシュに無ければ hash.db の `current_files` (全ファイルの SHA-256) を
    パス・サイズ・更新時刻で引き、一致すればそれを使うようにした (ログの `sha256 computed=N from hash.db=M`)。
    次の再起動では 1,000 件の SHA-256 が 10 秒 (前は 54〜72 秒)、サービスの起動し直しでは計算 1 件・hash.db から 60 件
  - 大きな転送や DB のコピーの最中に file / network のコミットが同時に 45〜75 秒止まったことがある (VM のディスク全体が
    詰まった時)。どの DB もアプリ側で捨てた数は 0 (12/04 以降)
  - 保持期間の処理が起動直後に走り、file 14.5 秒、registry 5.5 秒、image 5.6 秒かかって溜まった分の書き込みと重なっている

### テスト結果 (N1〜N5: 通信, Win10 22H2 VM)

- インストーラーで上書きすると、再起動なしでドライバがプロトコル v8 に入れ替わり、network.db が作られた
- 通信の PID: PowerShell の `Invoke-WebRequest https://example.com` → powershell.exe から 172.66.147.243:443 (TCP)、
  DNS は Dnscache の svchost.exe から 10.10.10.1:53 (UDP)、SSH の受信は sshd.exe (相手から、ローカル 22)、
  ループバックは両側の 2 行になった
- 名前: example.com・www.microsoft.com の通信に DNS の名前と SNI が付いた。存在しない名前の問い合わせは status 9003 で記録された
- 中身: example.com の HTTPS 1 通信で 8 行 5.5KB (送信 451B / 受信 5.0KB、暗号化されたまま)、DNS は 1 問い合わせ 2 行 (問い合わせと応答)
- `--verify` は flows / dns_queries / flow_data / flow_ends とも OK。`--export-pcap` で 13 通信 132 パケットの pcapng を書き、
  ブロックの構造・時刻の順・各通信のコメント (`xtrace flow #4 pid=2908 ...\sshd.exe` など) を確かめた
  (Wireshark では開いていない)
- ビューア: powershell.exe の「通信」に example.com / 172.66.147.243 / TCP 443、sshd.exe に 192.168.100.10 / TCP 22 (受信) 7 回、
  横断検索の「example.com」で powershell.exe が出た。書き出しボタンで 1 通信 14 パケットの pcapng ができた
- 未確認: 再起動直後 (BFE より前) の通信、大量の通信での中身のリングのあふれ、Driver Verifier 下での WFP

### テスト結果 (N6: 本物のパケット, Win10 22H2 VM)

- インストーラーで上書きすると、再起動なしでドライバがプロトコル v9 に入れ替わり、network.db に `packets` が足された
- `Invoke-WebRequest https://example.com` と `ping 1.1.1.1` の後: 93 パケット中 57 が通信に紐付いた。紐付かなかったのは
  サービスの起動前からの SSH (ローカル 22)、確立しなかった接続の SYN (neverssl.com:80 がタイムアウト、7680 番)、他の ICMP
- example.com の HTTPS 1 通信に 16 パケット: SYN (通信の始まりの 3ms 前) → SYN-ACK → ACK → ClientHello (213B) → … → RST/ACK。
  受信も IP ヘッダから取れた (IP ヘッダなし 0 件)
- `--verify` は packets を含めすべて OK。`--export-pcap` で 3 通信 34 パケット (本物 20 / 2 通信、残り 1 通信は N4 時点の記録から作成)
  の pcapng を書き、各パケットの IP の全長と caplen が一致すること・各通信の最初のパケットのコメントを確かめた (Wireshark では開いていない)
- 再起動: XTrace・XTraceSvc とも動き、起動 27 秒後 (BFE が動き出して WFP に登録した時) から通信とパケットが記録された。
  起動後の example.com の通信も SYN から本物のパケットで取れ、`--verify` は全 DB で OK
- 再起動後に、受信の 29 パケット (NetBIOS 137/138 番のブロードキャストなど) が IP ヘッダなしになっていた。IP ヘッダが前の MDL に
  あり、同じ MDL の中でしか戻っていなかったため。MdlChain と DataOffset から読むよう直して入れ直した後は、134 パケット中
  IP ヘッダなしは 0 件、138 番の受信も IP ヘッダから取れた
- 直した版で再起動: 起動 25 秒後から記録され、起動後 950 パケット中 877 が通信に紐付き、IP ヘッダなしは 0 件。
  example.com の通信は SYN (02) → SYN-ACK (12) → ACK (10) → データ (18) の順で 15 パケット、`--verify` は全 DB で OK
- 未確認: 大量の通信でのパケットのリングのあふれ、IPv6 の実通信、ループバック

### テスト結果 (N7: 通信の相手の詳しい情報, Win10 22H2 VM)

- example.com / www.wikipedia.org / github.com に PowerShell でつなぐと、それぞれ A / AAAA / MX / TXT / SOA / NS と逆引きを
  10.10.10.1 に問い合わせて保存し、RDAP で Cloudflare, Inc. (172.64.0.0/13)・Wikimedia Foundation, Inc. (103.102.166.0/24、APNIC)・
  Microsoft Corporation (20.0.0.0/11) が分かった
- Win10 の PowerShell は TLS 1.2 なので証明書が読めた (example.com は CN=example.com ← Cloudflare TLS Issuing ECC CA 3 ← … の 4 枚、
  SAN・期限・SHA-256)。xtrace 自身の RDAP の通信 (rdap.org → rdap.arin.net など) の証明書も入るが、その相手は調べない
- `Resolve-DnsName` の応答 (Dnscache の UDP 53 番) が取ったもの (source 1) として入り、www.bing.com の CNAME の連なりが
  dig と同じように出た。最初は 0 件だった: Dnscache は応答を受けてすぐソケットを閉じるので、通信の終わりが中身より先に届き、
  同じバッチの中で DNS の通信として忘れていた。忘れるのをバッチの後にして直した
- github.com の TXT は応答が切り詰められ (tc)、TCP での問い合わせも答えが無かった (ルーターが TCP の DNS に答えない) ので、レコード 0 件で残った
- `--verify` は新しい 5 つの表も含めすべて OK
- RDAP を各 RIR への直接の問い合わせに変えた後: www.heise.de・yandex.com → rdap.db.ripe.net、1.0.0.1 → rdap.apnic.net、
  www.lacnic.net → rdap.lacnic.net、afrinic.net → rdap.afrinic.net、Akamai / Cloudflare / OVH → rdap.arin.net に聞き、
  組織名 (Heise Gruppe GmbH & Co. KG、YANDEX LLC、APNIC Research and Development など) が分かった。
  保存した `raw` に vCard・メールアドレスは無い。`--verify` は OK。変更前に rdap.org 経由で入れた行 (応答そのまま) が残らないよう、
  VM の network.db は作り直した

### トラブルシュート

| 症状 | 原因 |
|---|---|
| `sc start` がエラー 577 | 署名が受け付けられない → テスト署名モード / Secure Boot を確認 |
| DebugView に `PsSetCreateProcessNotifyRoutineEx failed: 0xC0000022` | `/INTEGRITYCHECK` なし (wdk-build が自動付与するはず) |
| BSOD | `C:\Windows\MEMORY.DMP` をホストの WinDbg で開き `!analyze -v`。シンボルパスに `.pdb` の場所を追加 |
