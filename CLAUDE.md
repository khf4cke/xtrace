# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## このリポジトリ

xtrace — Windows のプロセス・ファイル・
レジストリ・イメージの読み込み・通信をカーネルドライバで捕捉して SQLite に記録し、egui のビューアで見る個人用ツール。
テスト署名モードの VM で動かす前提。README.md (日本語) が仕様書を兼ねていて、DB スキーマ・ドライバの仕様メモ・
VM でのテスト結果まで書いてある。挙動を変えたら README の該当箇所も直す。

- 返答・コメント・コミットメッセージ・README はすべて日本語
- レジストリのパスは NT パス (`\REGISTRY\MACHINE\...`) を使う。ファイルのパスもデバイス形式 (`\Device\HarddiskVolumeN\...`) のまま保存する

## コマンド

ホストは Windows。ドライバのビルドには WDK (eWDK / LLVM) が要るので、普段の確認はドライバを除いて行う。

```powershell
cargo build -p xtrace-svc -p xtrace-viewer
cargo test --workspace --exclude xtrace-driver
cargo test -p xtrace-viewer sorts_process_list        # 1 つだけ (名前の一部で絞る)
cargo clippy --workspace --exclude xtrace-driver --all-targets
cargo fmt --all
.\scripts\build-driver.ps1 [-Release]                 # ドライバだけ (ビルド → .sys → テスト署名)。target\<profile>\package\
.\scripts\package.ps1                                 # 配布物: dist\xtrace-setup-<ver>.exe と zip (リリースビルド・カタログ署名・Inno Setup)
```

- `cargo make` はこの環境では動かないので、スクリプトは素の `cargo build` を使う。ホストはメモリが少なく rustc が
  落ちる (ACCESS_VIOLATION) ことがあるので、その時は `-j 4` で再実行する
- `panic = "abort"` (カーネル側に合わせてユーザーモードも)、CRT は静的リンク (`.cargo/config.toml`)
- ビューアのリリースビルドは管理者マニフェスト付き (`crates/xtrace-viewer/build.rs`) なので、`cargo test --release` の
  テスト exe も昇格を求めて動かない。開発中はデバッグビルドで、DB のコピーを開く:
  `cargo run -p xtrace-viewer -- <DB のフォルダ>`
- 実 DB での読み込みテスト (ignored): `$env:XTRACE_DB_DIR='<フォルダ>'; cargo test -p xtrace-viewer real_db -- --ignored --nocapture`
- 動いている DB を本体と `-wal` で別々にコピーすると食い違う。`VACUUM INTO` で一貫したコピーを作る
- 起動中のビューア / サービスの exe はロックされてビルドが「アクセスが拒否されました (os error 5)」で失敗する。先に止める

## 全体の構造

```
カーネル (xtrace-driver)                    ユーザーモード (xtrace-svc, サービス XTraceSvc)          ビューア
 プロセス通知 / ミニフィルタ / レジストリ  ──IOCTL──▶ recorder.rs のメインループ ──▶ 6 つの SQLite DB ──▶ xtrace-viewer
 コールバック / イメージ通知 / WFP           (\\.\XTrace)  各 DB は別ファイル・別スレッドの writer   (読み取り専用)
 → 種類ごとのリングバッファ                               ETW の DNS、相手の調査 (DNS / RDAP)
```

- **xtrace-common** (`no_std`): ドライバとサービスが共有する `#[repr(C)]` のイベント構造体・IOCTL・`PROTOCOL_VERSION`。
  構造体やフラグを変えたら `PROTOCOL_VERSION` を上げ、ドライバとサービスを一緒に入れ替える (版が違うと接続を拒む)。
  DB の表や列を変えたら `DB_SCHEMA_VERSION` (6 つの DB で共通、初版は 1) を上げ、サービスの `schema.rs` に前の版からの移行を書く
  (今は版が違う DB をサービスもビューアも開かない)。
  `protect.rs` は自己防衛の共有部分 (解除の Ed25519 署名の確認、守るファイル・キーの名前の判定。ホストでテストできる)。
  `unlock.pub` は解除の公開鍵 (秘密鍵はホストの `%USERPROFILE%\.xtrace\unlock.key` だけ。リポジトリに入れない)
- **xtrace-driver** (WDM + ミニフィルタ、windows-drivers-rs): 種類ごとに別のリング (プロセス / ファイル / レジストリ /
  イメージ / 通信の始まり・終わり / 通信の中身 / 本物の IP パケット)。あふれたら捨てて数を返す。
  `flt.rs` / `wfp_sys.rs` は build.rs の bindgen で作るバインディング。IRQL・ロック・プールの種類の決まりは
  README の「ドライバの仕様メモ」にあり、破ると BSOD になる (例: レジストリの値のコピー先は非ページプール、
  WFP のコールバックは DISPATCH_LEVEL、Drop で解放する型に `bool::then_some` を使わない)。
  `protect.rs` は自己防衛 (アンロード拒否・サービスのプロセスの保護・解除の IOCTL)。レジストリとファイルの拒否は regops / fileops にある
- **xtrace-svc**: `recorder.rs` がドライバから読み、`db.rs` (process.db) / `filedb.rs` (file.db) /
  `regdb.rs` (registry.db) / `imagedb.rs` (image.db) / `netdb.rs` (network.db) / `hashdb.rs` (hash.db) がそれぞれ別スレッドでまとめて INSERT する (WAL)。他の DB の行は `processes` (pid + 開始時刻) に紐付ける。
  `chain.rs` は改ざん検出のハッシュチェーン (各行に `chain_hash`。`--verify` で検証)。
  `hashdb.rs` は固定ドライブの全ファイルの SHA-256 (起動 60 秒後にスキャン、その後はファイル操作をきっかけに計算し直す)。
  止まっていた間の変更は起動直後に NTFS の変更ジャーナル (`usn.rs`) から拾い、読んだ位置を `journals` 表に保存する。
  計算スレッドは結果を書き込みスレッドへ送るだけで、行は pid ときっかけの操作の時刻だけ持つ (processes 表は無い)。
  `netdb.rs` の `PacketMatcher` は PID の無い IP パケットを 5 タプル (ICMP は echo の id / seq や中の元パケット) で通信に紐付ける。
  `service.rs` はサービスの install / 実行、`guard.rs` はサービスとドライバを SYSTEM 以外が止められないようにする権限設定、
  `unlock.rs` はドライバの守りを外す・戻すコマンド (`challenge` / `unlock <署名>` / `lock`) とホストの `keygen` / `sign-unlock`、
  それ以外の `--show*` などはコンソールのコマンド (`main.rs`)
- **xtrace-pcap**: 通信を pcapng に書き出す・IP / ICMP の解析・相手の詳しい情報 (`peer.rs`)。サービスとビューアで共用
- **xtrace-rdap**: RDAP で IP の持ち主を調べる。回数の上限 (24 時間 500 回、うちビューア 100 回) はサービスと
  ビューアでファイルを共有して守る。利用条件のため結果を公開・配布しない
- **xtrace-viewer** (egui 0.38): `data.rs` が DB を読み取り専用で開いて `Snapshot` (プロセスの木) を作り、選んだプロセスの
  中身は `load_detail` で別スレッドで読む。重い読み込みはすべて `channel` + スレッドで行い、`App::poll` で受け取る。
  `theme.rs` に配色 (ライト / ダーク) と部品 (segmented・badge・card)。左端のレールで 詳細 / 全体図 (`graph.rs`) /
  時間軸 (`timeline.rs`) / 横断検索 (`search.rs`) / イメージ (`images.rs`) を切り替える。
  画面の時刻はすべてローカル時刻 (SQLite の `localtime` か `FileTimeToLocalFileTime`)。サービスのコマンドの出力は UTC

## テスト VM

ドライバの動作確認はホストではなく VM で行う (詳しくは README のインストール・テスト結果)。

- SSH の別名 `kernel-test-pc` (Win10 22H2、テスト署名、管理者)。Windows の OpenSSH
  (`C:\Windows\System32\OpenSSH\ssh.exe` / `scp.exe`) を使う。デスクトップにログオンしている人はいないので GUI は出せない
- 配布: `.\scripts\package.ps1` → `dist\xtrace-setup-0.1.0.exe` を VM の `C:\work\dist\` へ scp →
  ホストで `.\scripts\unlock-vm.ps1 -Deploy` (署名付きでドライバの守りを 30 分外し、VM の `C:\work\deploy.ps1` でサイレントインストール)
- VM の DB を見る: `C:\work\sql.exe <db> "<sql>"`。複雑な SQL は引用符が崩れるので .ps1 に書いて送る。
  手元で見るときは `C:\work\dbcopy.ps1` (VACUUM INTO) で作ったコピーを持ってきてビューアで開く
- サービスとドライバは管理者・SYSTEM でも止められない (`guard.rs` とドライバの `protect.rs`)。手で止める・設定を変える・
  ファイルを触るときも先に `.\scripts\unlock-vm.ps1` (終わったら `-Lock`)。ドライバが守っている間は `Program Files\xtrace` と
  サービスのキーへの書き込み、`fltmc unload` も拒否される
- VM の再起動は必ずユーザーに確かめてから
