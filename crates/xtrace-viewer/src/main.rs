//! xtrace-viewer: 保存した DB を読んで、プロセスの親子ツリーと
//! 各プロセスが操作したファイル・レジストリを図と一覧で見る。
//!
//! 使い方: `xtrace-viewer.exe [DB のフォルダ]` (既定は C:\ProgramData\xtrace)。
//! DB は読み取り専用で開くので、サービスが動いたままでも使える (読むには管理者権限が要る)。

#![windows_subsystem = "windows"]

mod data;
mod diagram;
mod graph;
mod images;
mod search;
mod theme;
mod timeline;
mod verify;

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, Sender, channel},
    },
};

use data::{Detail, Histogram, Op, Snapshot, Target};
use egui::{Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};

const DEFAULT_DIR: &str = r"C:\ProgramData\xtrace";

fn main() -> eframe::Result {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_DIR.to_owned());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 900.0])
            .with_title("xtrace viewer"),
        ..Default::default()
    };
    eframe::run_native(
        "xtrace-viewer",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(App::new(dir)))
        }),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    Hour,
    Day,
    Week,
    All,
}

impl Range {
    const ALL: [Range; 4] = [Range::Hour, Range::Day, Range::Week, Range::All];

    fn label(self) -> &'static str {
        match self {
            Range::Hour => "直近 1 時間",
            Range::Day => "直近 24 時間",
            Range::Week => "直近 7 日",
            Range::All => "全期間",
        }
    }

    fn from(self) -> Option<i64> {
        let secs = match self {
            Range::Hour => 3600,
            Range::Day => 86_400,
            Range::Week => 7 * 86_400,
            Range::All => return None,
        };
        Some(data::filetime_now() - secs * data::FILETIME_SEC)
    }
}

/// 左の一覧の並べ替え
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SortKey {
    /// 記録の順 (起動の順。操作の多い順の一覧は操作数の多い順)
    Default,
    Name,
    Pid,
    Start,
    End,
    /// ファイル + レジストリの操作数
    Ops,
    /// 通信の数
    Nets,
}

impl SortKey {
    const ALL: [SortKey; 7] = [
        SortKey::Default,
        SortKey::Name,
        SortKey::Pid,
        SortKey::Start,
        SortKey::End,
        SortKey::Ops,
        SortKey::Nets,
    ];

    fn label(self) -> &'static str {
        match self {
            SortKey::Default => "既定",
            SortKey::Name => "名前",
            SortKey::Pid => "PID",
            SortKey::Start => "開始",
            SortKey::End => "終了",
            SortKey::Ops => "操作数",
            SortKey::Nets => "通信数",
        }
    }
}

/// `idx` (snap.procs の添字) を `key` で並べ替える。同じ値なら起動の順。
/// 終了は記録の無いもの (実行中など) を一番後ろにする (降順なら一番前)
fn sort_procs(procs: &[data::Proc], idx: &mut [usize], key: SortKey, desc: bool, subtree: bool) {
    if key == SortKey::Default {
        return;
    }
    let ops = |p: &data::Proc| {
        if subtree {
            p.subtree_files + p.subtree_regs
        } else {
            p.files + p.regs
        }
    };
    idx.sort_by(|&a, &b| {
        let (pa, pb) = (&procs[a], &procs[b]);
        let o = match key {
            SortKey::Default => std::cmp::Ordering::Equal,
            SortKey::Name => pa.name.to_lowercase().cmp(&pb.name.to_lowercase()),
            SortKey::Pid => pa.pid.cmp(&pb.pid),
            SortKey::Start => pa.start.cmp(&pb.start),
            SortKey::End => pa.end.unwrap_or(i64::MAX).cmp(&pb.end.unwrap_or(i64::MAX)),
            SortKey::Ops => ops(pa).cmp(&ops(pb)),
            SortKey::Nets => pa.nets.cmp(&pb.nets),
        };
        let o = if desc { o.reverse() } else { o };
        o.then(pa.start.cmp(&pb.start))
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    /// 親子ツリー
    Tree,
    /// 実行中のものだけのツリー
    Running,
    /// 操作の多い順の平らな一覧
    Ranking,
}

/// 右側の表示
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    /// 選んだプロセスの詳細
    Detail,
    /// 親子関係だけの全体図
    Graph,
    /// 時間軸
    Timeline,
    /// 4 つの DB の横断検索
    Search,
    /// 実行ファイル (イメージ) ごとの通信とプロセス
    Images,
    /// ハッシュチェーンの検証 (改ざんの検出)
    Verify,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Diagram,
    Targets,
    Files,
    Registry,
    /// 読み込んだ DLL など
    Modules,
    /// 通信
    Network,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListMode {
    /// ファイル / キーごとにまとめる
    Grouped,
    /// 操作を時刻順に
    Timeline,
}

/// 「通信」タブで見る範囲
#[derive(Clone, Copy, PartialEq, Eq)]
enum NetScope {
    /// 選んだプロセスだけ
    Process,
    /// 同じイメージ (実行ファイル) のすべてのプロセス
    Image,
}

/// 同じイメージのプロセスの通信 (読み込んだ時の generation, イメージの NT パス)
type ImageKey = (u64, String);

/// その場で調べた RDAP の結果 (相手, アドレス, 結果。調べ中は None)
type RdapLive = (String, String, Option<Result<String, String>>);
type RdapLive3 = (String, String, Result<String, String>);

struct App {
    dir: String,
    range: Range,
    search: String,
    snap: Option<Arc<Snapshot>>,
    loading: Option<Receiver<Snapshot>>,
    expanded: HashSet<usize>,
    selected: Option<usize>,
    /// 一覧をこの行までスクロールする
    scroll_to_selected: bool,
    detail: Option<(usize, Arc<Detail>)>,
    detail_rx: Option<(usize, Receiver<Detail>)>,
    layout: Option<(usize, diagram::Layout)>,
    tab: Tab,
    list_mode: ListMode,
    /// 子孫を含めた件数で表示するか
    subtree_counts: bool,
    /// 左の一覧の種類
    side: Side,
    /// 左の一覧の並べ替え (ツリーは同じ親の子どうしを並べ替える)
    sort_key: SortKey,
    sort_desc: bool,
    /// 右側の表示
    view: View,
    /// 読み込むたびに増やす (全体図・時間軸の作り直しの判定)
    generation: u64,
    /// 全体図 (作った時の generation, 実行中だけか, 図)
    graph: Option<(u64, bool, graph::Graph)>,
    /// 全体図で見ている範囲
    graph_rect: egui::Rect,
    /// 次に描く時に全体図を選んだプロセスに合わせる
    graph_focus: bool,
    /// 時間軸で見ている範囲 (作った時の generation)
    timeline: Option<(u64, timeline::Window)>,
    hist: Option<(u64, Arc<Histogram>)>,
    hist_rx: Option<(u64, Receiver<Histogram>)>,
    /// ファイル / レジストリ一覧の絞り込み
    filter: String,
    /// 次に描く時に関係図を選んだプロセスまでスクロールする
    scroll_diagram: bool,
    /// ツリーに出す行 (プロセス番号, 深さ)。展開・検索が変わったら作り直す
    rows: Vec<(usize, usize)>,
    rows_dirty: bool,
    /// 横断検索の検索語と、探す DB
    find: String,
    find_scope: search::Scope,
    /// 結果 (検索した時の generation)。読み直すとプロセスの番号が変わるので捨てる
    found: Option<(u64, Arc<search::Results>)>,
    find_rx: Option<(u64, Receiver<search::Results>)>,
    /// 結果を種類で絞る
    found_kind: Option<search::HitKind>,
    /// pcapng の書き出し中
    export_rx: Option<Receiver<Result<(PathBuf, xtrace_pcap::ExportStats), String>>>,
    /// 書き出しの結果 (表示する文, 書いたファイル)
    export_msg: Option<(String, Option<PathBuf>)>,
    /// 「通信」タブで選んだ相手 (名前か IP) と、その詳しい情報 (読み込み中は None)
    peer: Option<(String, Option<Result<xtrace_pcap::peer::Report, String>>)>,
    peer_rx: Option<Receiver<(String, Result<xtrace_pcap::peer::Report, String>)>>,
    /// RDAP をその場で問い合わせる (ビューアに 1 つ。間隔と 24 時間の回数の上限を共有する)
    rdap: Arc<Mutex<xtrace_rdap::Client>>,
    /// その場で調べた結果 (相手, アドレス, 結果。調べ中は None)
    rdap_live: Vec<RdapLive>,
    rdap_tx: Sender<RdapLive3>,
    rdap_rx: Receiver<RdapLive3>,
    /// RDAP の回数・停止 (サービスとビューアで共有するファイルを 5 秒ごとに読む)
    rdap_status: Option<(std::time::Instant, Result<xtrace_rdap::Status, String>)>,
    /// Ctrl+K の検索の窓
    palette: Palette,
    /// DB のファイルの合計の大きさ (読み込んだ時に数える)
    db_bytes: u64,
    /// 「通信」タブで見る範囲
    net_scope: NetScope,
    /// 同じイメージのすべてのプロセスの通信 (プロセス数も)
    image_net: Option<(ImageKey, usize, Arc<Detail>)>,
    image_net_rx: Option<(ImageKey, usize, Receiver<Detail>)>,
    /// 「イメージ」の画面
    img: images::ImageState,
    /// 「改ざんの検出」: 最後の検証の結果と、検証中の受け口
    verify: verify::VerifyState,
    /// ファイルの中身の履歴の窓
    hash_hist: Option<data::HashHistory>,
}

/// Ctrl+K の検索の窓: プロセスは打つたびに、他の DB は Enter で横断検索する
#[derive(Default)]
struct Palette {
    open: bool,
    query: String,
    /// 上下キーで選んでいる行
    cursor: usize,
    /// 開いた直後に入力欄に入力を向ける
    focus: bool,
}

impl App {
    fn new(dir: String) -> Self {
        let (rdap_tx, rdap_rx) = channel();
        let mut app = Self {
            dir,
            range: Range::Day,
            search: String::new(),
            snap: None,
            loading: None,
            expanded: HashSet::new(),
            selected: None,
            scroll_to_selected: false,
            detail: None,
            detail_rx: None,
            layout: None,
            tab: Tab::Diagram,
            list_mode: ListMode::Grouped,
            subtree_counts: false,
            side: Side::Tree,
            sort_key: SortKey::Default,
            sort_desc: false,
            view: View::Detail,
            generation: 0,
            graph: None,
            graph_rect: egui::Rect::NOTHING,
            graph_focus: false,
            timeline: None,
            hist: None,
            hist_rx: None,
            filter: String::new(),
            scroll_diagram: false,
            rows: Vec::new(),
            rows_dirty: true,
            find: String::new(),
            find_scope: search::Scope::default(),
            found: None,
            find_rx: None,
            found_kind: None,
            export_rx: None,
            export_msg: None,
            peer: None,
            peer_rx: None,
            rdap: Arc::new(Mutex::new(xtrace_rdap::Client::new(
                xtrace_rdap::RdapServer::Iana,
                xtrace_rdap::Source::Viewer,
            ))),
            rdap_status: None,
            rdap_live: Vec::new(),
            rdap_tx,
            rdap_rx,
            palette: Palette::default(),
            db_bytes: 0,
            net_scope: NetScope::Process,
            image_net: None,
            image_net_rx: None,
            img: images::ImageState::default(),
            hash_hist: None,
            verify: Default::default(),
        };
        app.reload(None);
        app
    }

    fn reload(&mut self, ctx: Option<&egui::Context>) {
        let (tx, rx) = channel();
        let dir = PathBuf::from(&self.dir);
        let from = self.range.from();
        let ctx = ctx.cloned();
        std::thread::spawn(move || {
            let snap = data::load(&dir, from);
            let _ = tx.send(snap);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
        self.loading = Some(rx);
    }

    fn select(&mut self, i: usize, ctx: &egui::Context) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        self.selected = Some(i);
        self.scroll_to_selected = true;
        // 先祖を開いてツリーに見えるようにする
        let mut p = snap.procs[i].parent;
        while let Some(pi) = p {
            if self.expanded.insert(pi) {
                self.rows_dirty = true;
            }
            p = snap.procs[pi].parent;
        }
        self.layout = Some((i, diagram::layout(&snap, i)));
        self.scroll_diagram = true;
        self.graph_focus = true;
        if self.detail.as_ref().is_none_or(|(d, _)| *d != i) {
            self.filter.clear();
        }
        if self.detail.as_ref().is_some_and(|(d, _)| *d == i) {
            return;
        }
        let proc_ = &snap.procs[i];
        let (file_ids, reg_ids, image_ids, net_ids) = (
            proc_.file_ids.clone(),
            proc_.reg_ids.clone(),
            proc_.image_ids.clone(),
            proc_.net_ids.clone(),
        );
        let (dir, from) = (snap.dir.clone(), snap.from);
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(data::load_detail(
                &dir, from, &file_ids, &reg_ids, &image_ids, &net_ids,
            ));
            ctx.request_repaint();
        });
        self.detail_rx = Some((i, rx));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        // RDAP の回数・停止 (サービスとビューアで共有)。5 秒ごとに読み、上限・停止を画面の上に出す
        if self
            .rdap_status
            .as_ref()
            .is_none_or(|(t, _)| t.elapsed() > std::time::Duration::from_secs(5))
        {
            self.rdap_status = Some((
                std::time::Instant::now(),
                xtrace_rdap::status(&xtrace_rdap::default_usage_path()),
            ));
        }
        ctx.request_repaint_after(std::time::Duration::from_secs(5));
        if let Some(rx) = &self.loading
            && let Ok(snap) = rx.try_recv()
        {
            self.loading = None;
            // 読み直しても同じプロセスを選んだままにする
            let keep = self
                .selected
                .zip(self.snap.as_ref())
                .map(|(i, s)| (s.procs[i].pid, s.procs[i].start));
            self.snap = Some(Arc::new(snap));
            self.generation += 1;
            self.graph = None;
            self.graph_rect = egui::Rect::NOTHING;
            self.timeline = None;
            self.expanded.clear();
            self.selected = None;
            self.detail = None;
            self.detail_rx = None;
            self.layout = None;
            self.rows_dirty = true;
            self.db_bytes = std::fs::read_dir(&self.dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "db"))
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum();
            let snap = self.snap.clone().unwrap();
            if let Some(i) =
                keep.and_then(|k| snap.procs.iter().position(|p| (p.pid, p.start) == k))
            {
                self.select(i, ctx);
            }
        }
        if let Some((i, rx)) = &self.detail_rx
            && let Ok(d) = rx.try_recv()
        {
            self.detail = Some((*i, Arc::new(d)));
            self.detail_rx = None;
        }
        if let Some((key, n, rx)) = &self.image_net_rx
            && let Ok(d) = rx.try_recv()
        {
            self.image_net = Some((key.clone(), *n, Arc::new(d)));
            self.image_net_rx = None;
        }
        if let Some((g, rx)) = &self.hist_rx
            && let Ok(h) = rx.try_recv()
        {
            self.hist = Some((*g, Arc::new(h)));
            self.hist_rx = None;
        }
        if let Some(rx) = &self.export_rx
            && let Ok(r) = rx.try_recv()
        {
            self.export_rx = None;
            self.export_msg = Some(match r {
                Ok((path, s)) => (
                    format!(
                        "{} に書き出しました ({} 通信, {} パケット。本物 {} パケット / {} 通信、残りは記録から作成)",
                        path.display(),
                        s.flows,
                        s.packets,
                        s.real_packets,
                        s.real_flows
                    ),
                    Some(path),
                ),
                Err(e) => (format!("書き出せませんでした: {e}"), None),
            });
        }
        while let Ok((t, a, r)) = self.rdap_rx.try_recv() {
            if let Some(e) = self
                .rdap_live
                .iter_mut()
                .find(|e| e.0 == t && e.1 == a && e.2.is_none())
            {
                e.2 = Some(r);
                self.rdap_status = None;
            }
        }
        if let Some(rx) = &self.peer_rx
            && let Ok((target, r)) = rx.try_recv()
        {
            self.peer_rx = None;
            if let Some((t, info)) = &mut self.peer
                && *t == target
            {
                *info = Some(r);
            }
        }
        if let Some((g, rx)) = &self.find_rx
            && let Ok(r) = rx.try_recv()
        {
            self.found = Some((*g, Arc::new(r)));
            self.find_rx = None;
        }
        if self.loading.is_some()
            || self.detail_rx.is_some()
            || self.hist_rx.is_some()
            || self.find_rx.is_some()
            || self.export_rx.is_some()
            || self.peer_rx.is_some()
            || self.rdap_live.iter().any(|e| e.2.is_none())
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    fn rebuild_rows(&mut self) {
        self.rows.clear();
        self.rows_dirty = false;
        let Some(snap) = &self.snap else { return };
        let (key, desc, subtree) = (self.sort_key, self.sort_desc, self.subtree_counts);
        let sort = |v: &mut Vec<usize>| sort_procs(&snap.procs, v, key, desc, subtree);
        let q = self.search.trim().to_lowercase();
        let matches = |p: &data::Proc| {
            q.is_empty()
                || p.name.to_lowercase().contains(&q)
                || p.pid.to_string() == q
                || p.cmdline
                    .as_deref()
                    .is_some_and(|c| c.to_lowercase().contains(&q))
                || p.image.to_lowercase().contains(&q)
        };
        if self.side == Side::Running {
            // 実行中のものだけ。親は一番近い実行中の先祖。検索中は一致したものを平らに
            if !q.is_empty() {
                let mut v: Vec<usize> = (0..snap.procs.len())
                    .filter(|&i| snap.procs[i].alive && matches(&snap.procs[i]))
                    .collect();
                sort(&mut v);
                self.rows = v.into_iter().map(|i| (i, 0)).collect();
                return;
            }
            let (mut roots, children) = graph::forest(snap, true);
            sort(&mut roots);
            let mut stack: Vec<(usize, usize)> = roots.iter().rev().map(|&r| (r, 0)).collect();
            while let Some((i, d)) = stack.pop() {
                self.rows.push((i, d));
                let mut kids = children[i].clone();
                sort(&mut kids);
                for &c in kids.iter().rev() {
                    stack.push((c, d + 1));
                }
            }
            return;
        }
        if self.side == Side::Ranking {
            // 操作の多い順 (操作のあるものだけ、平らに)
            let count = |p: &data::Proc| {
                if self.subtree_counts {
                    p.subtree_files + p.subtree_regs
                } else {
                    p.files + p.regs
                }
            };
            let mut v: Vec<usize> = (0..snap.procs.len())
                .filter(|&i| count(&snap.procs[i]) > 0 && matches(&snap.procs[i]))
                .collect();
            v.sort_by_key(|&i| std::cmp::Reverse(count(&snap.procs[i])));
            sort(&mut v);
            self.rows = v.into_iter().map(|i| (i, 0)).collect();
            return;
        }
        if !q.is_empty() {
            // 検索中は一致したものを平らに並べる
            let mut v: Vec<usize> = (0..snap.procs.len())
                .filter(|&i| matches(&snap.procs[i]))
                .collect();
            sort(&mut v);
            self.rows = v.into_iter().map(|i| (i, 0)).collect();
            return;
        }
        let mut roots = snap.roots.clone();
        sort(&mut roots);
        let mut stack: Vec<(usize, usize)> = roots.iter().rev().map(|&r| (r, 0)).collect();
        while let Some((i, d)) = stack.pop() {
            self.rows.push((i, d));
            if self.expanded.contains(&i) {
                let mut kids = snap.procs[i].children.clone();
                sort(&mut kids);
                for &c in kids.iter().rev() {
                    stack.push((c, d + 1));
                }
            }
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let p = theme::pal(ui);
        ui.horizontal(|ui| {
            ui.label(theme::bold("xtrace", 16.0).color(p.text));
            ui.add_space(6.0);
            ui.label(RichText::new("📁").color(p.weak))
                .on_hover_text("DB のフォルダ (Enter で読み込む)");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.dir)
                    .font(egui::TextStyle::Monospace)
                    .margin(egui::Margin::symmetric(8, 5))
                    .desired_width(230.0),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut changed = enter;
            let items: Vec<(Range, String)> = Range::ALL
                .iter()
                .map(|&r| (r, r.label().trim_start_matches("直近 ").to_owned()))
                .collect();
            changed |= theme::segmented(ui, &mut self.range, &items);
            if ui
                .button("⟳ 読み直す")
                .on_hover_text("DB をもう一度読む")
                .clicked()
            {
                changed = true;
            }
            if changed && self.loading.is_none() {
                self.reload(Some(ui.ctx()));
            }
            if self.loading.is_some() {
                ui.spinner();
                ui.label(RichText::new("読み込み中…").color(p.weak));
            }
            // 右端: 横断検索の窓を開く
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let w = ui.available_width().clamp(200.0, 460.0);
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(w, 30.0), egui::Sense::click());
                let hovered = resp.hovered();
                ui.painter().rect(
                    rect,
                    egui::CornerRadius::same(8),
                    p.field,
                    egui::Stroke::new(1.0, if hovered { p.accent } else { p.field }),
                    egui::StrokeKind::Inside,
                );
                ui.painter().text(
                    rect.left_center() + egui::vec2(10.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    "🔍  プロセス・ファイル・レジストリ・DLL・通信を検索",
                    egui::FontId::proportional(13.0),
                    p.weak,
                );
                ui.painter().text(
                    rect.right_center() - egui::vec2(10.0, 0.0),
                    egui::Align2::RIGHT_CENTER,
                    "Ctrl K",
                    egui::FontId::proportional(11.0),
                    p.weak,
                );
                if resp.on_hover_cursor(egui::CursorIcon::Text).clicked() {
                    self.palette.open = true;
                    self.palette.focus = true;
                    self.palette.cursor = 0;
                }
            });
        });
        if let Some(s) = &self.snap
            && !s.warnings.is_empty()
        {
            ui.add_space(2.0);
            for w in &s.warnings {
                ui.colored_label(ui.visuals().warn_fg_color, format!("読めませんでした: {w}"));
            }
        }
    }

    /// 左端のアイコンの列: 右側の表示の切り替えとテーマ
    fn rail(&mut self, ui: &mut Ui) {
        ui.vertical_centered(|ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for (view, icon, tip) in [
                (View::Detail, "📋", "プロセスの詳細"),
                (View::Graph, "🔗", "親子関係の全体図"),
                (View::Timeline, "📊", "時間軸"),
                (View::Search, "🔍", "横断検索 (Ctrl+K でも開ける)"),
                (
                    View::Images,
                    "📦",
                    "イメージ: 実行ファイルごとのプロセスと通信",
                ),
                (
                    View::Verify,
                    "🛡",
                    "改ざんの検出: DB のハッシュチェーンを確かめる",
                ),
            ] {
                if theme::icon_button(ui, icon, self.view == view, 38.0)
                    .on_hover_text(tip)
                    .clicked()
                {
                    self.view = view;
                }
            }
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                let pref = ui.ctx().options(|o| o.theme_preference);
                let (icon, next, tip) = match pref {
                    egui::ThemePreference::System => (
                        "🖥",
                        egui::ThemePreference::Light,
                        "テーマ: Windows に合わせる",
                    ),
                    egui::ThemePreference::Light => {
                        ("☀", egui::ThemePreference::Dark, "テーマ: ライト")
                    }
                    egui::ThemePreference::Dark => {
                        ("🌙", egui::ThemePreference::System, "テーマ: ダーク")
                    }
                };
                if theme::icon_button(ui, icon, false, 38.0)
                    .on_hover_text(format!("{tip} (クリックで切り替え)"))
                    .clicked()
                {
                    ui.ctx().set_theme(next);
                }
            });
        });
    }

    /// 下の状態バー: 読み込み・件数・RDAP の回数・DB の大きさ
    fn status_bar(&mut self, ui: &mut Ui) {
        let p = theme::pal(ui);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 18.0;
            let small = |t: String| RichText::new(t).size(11.5).color(p.weak);
            let (dot, state) = if self.loading.is_some() {
                (p.warn_fg, "読み込み中".to_owned())
            } else if self.snap.as_ref().is_some_and(|s| !s.warnings.is_empty()) {
                (p.danger_fg, "一部の DB を読めませんでした".to_owned())
            } else {
                (p.ok, "読み込み済み".to_owned())
            };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.5, dot);
                ui.label(small(state));
            });
            if let Some(s) = &self.snap {
                let logged = s.procs.iter().filter(|p| !p.context).count();
                let running = s.procs.iter().filter(|p| p.alive).count();
                ui.label(small(format!("プロセス {logged} (実行中 {running})")));
                ui.label(small(format!("読み込み {:.1} 秒", s.elapsed.as_secs_f32())));
                ui.label(small(self.range.label().to_owned()));
            }
            match &self.rdap_status {
                Some((_, Ok(s))) => {
                    let t = format!(
                        "RDAP 24 時間 {} / {} (ビューア {} / {})",
                        s.used,
                        xtrace_rdap::DAILY_MAX,
                        s.viewer_used,
                        xtrace_rdap::VIEWER_DAILY_MAX
                    );
                    ui.label(small(t)).on_hover_text(
                        "通信相手の持ち主の問い合わせ回数 (サービスとビューアで共有)",
                    );
                }
                Some((_, Err(e))) => {
                    ui.label(small("RDAP の回数を読めません".into()))
                        .on_hover_text(e.as_str());
                }
                None => {}
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.db_bytes > 0 {
                    ui.label(small(format!("DB {}", data::bytes(self.db_bytes as i64))))
                        .on_hover_text(self.dir.as_str());
                }
            });
        });
    }

    fn tree(&mut self, ui: &mut Ui) {
        if self.rows_dirty {
            self.rebuild_rows();
        }
        let Some(snap) = self.snap.clone() else {
            return;
        };
        let pal = theme::pal(ui);
        let running = snap.procs.iter().filter(|p| p.alive).count();
        let items = [
            (Side::Tree, "ツリー".to_owned()),
            (Side::Running, format!("実行中 {running}")),
            (Side::Ranking, "操作の多い順".to_owned()),
        ];
        if theme::segmented(ui, &mut self.side, &items) {
            self.rows_dirty = true;
        }
        ui.add_space(4.0);
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("🔍 名前・PID・コマンドラインで絞り込み")
                    .margin(egui::Margin::symmetric(8, 5))
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            self.rows_dirty = true;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} 行", self.rows.len()))
                    .size(12.0)
                    .color(pal.weak),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if self.side == Side::Tree {
                    if theme::icon_button(ui, "−", false, 26.0)
                        .on_hover_text("すべて閉じる")
                        .clicked()
                    {
                        self.expanded.clear();
                        self.rows_dirty = true;
                    }
                    if theme::icon_button(ui, "+", false, 26.0)
                        .on_hover_text("すべて開く")
                        .clicked()
                    {
                        self.expanded = (0..snap.procs.len())
                            .filter(|&i| !snap.procs[i].children.is_empty())
                            .collect();
                        self.rows_dirty = true;
                    }
                }
                let before = (self.sort_key, self.sort_desc);
                if self.sort_key != SortKey::Default
                    && theme::icon_button(ui, if self.sort_desc { "↓" } else { "↑" }, true, 26.0)
                        .on_hover_text(if self.sort_desc {
                            "降順 (クリックで昇順)"
                        } else {
                            "昇順 (クリックで降順)"
                        })
                        .clicked()
                {
                    self.sort_desc = !self.sort_desc;
                }
                egui::ComboBox::from_id_salt("proc_sort")
                    .selected_text(format!("並び: {}", self.sort_key.label()))
                    .width(112.0)
                    .show_ui(ui, |ui| {
                        for k in SortKey::ALL {
                            ui.selectable_value(&mut self.sort_key, k, k.label());
                        }
                    });
                if (self.sort_key, self.sort_desc) != before {
                    self.rows_dirty = true;
                    self.scroll_to_selected = true;
                }
            });
        });
        if ui
            .checkbox(
                &mut self.subtree_counts,
                RichText::new("子孫も含めて数える").size(12.5),
            )
            .changed()
        {
            self.rows_dirty = true;
        }
        if self.side == Side::Running {
            ui.label(
                RichText::new(format!("実行中 = {}", snap.alive_basis))
                    .size(11.5)
                    .color(pal.weak),
            );
        }
        ui.add_space(2.0);
        let row_h = 30.0;
        let mut area = egui::ScrollArea::vertical().auto_shrink(false);
        if self.scroll_to_selected {
            if self.rows_dirty {
                self.rebuild_rows();
            }
            if let Some(pos) = self
                .selected
                .and_then(|s| self.rows.iter().position(|&(i, _)| i == s))
            {
                let y = pos as f32 * row_h;
                area = area.vertical_scroll_offset((y - 200.0).max(0.0));
            }
            self.scroll_to_selected = false;
        }
        let mut toggle = None;
        let mut pick = None;
        let rows = &self.rows;
        // 検索中・操作の多い順は平らな一覧、実行中は全部開いた木なので開閉しない
        let flat = self.side != Side::Tree || !self.search.trim().is_empty();
        let subtree = self.subtree_counts;
        let selected = self.selected;
        let expanded = &self.expanded;
        // 行の間は空けない (show_rows は行の高さ + 間で見える行を数える)
        ui.spacing_mut().item_spacing.y = 0.0;
        area.show_rows(ui, row_h, rows.len(), |ui, range| {
            for &(i, depth) in &rows[range] {
                let p = &snap.procs[i];
                let (f, r) = if subtree {
                    (p.subtree_files, p.subtree_regs)
                } else {
                    (p.files, p.regs)
                };
                match proc_row(
                    ui,
                    p,
                    depth,
                    flat,
                    expanded.contains(&i),
                    selected == Some(i),
                    (f, r),
                ) {
                    RowClick::Toggle => toggle = Some(i),
                    RowClick::Pick => pick = Some(i),
                    RowClick::None => {}
                }
            }
        });
        if let Some(i) = toggle {
            if !self.expanded.remove(&i) {
                self.expanded.insert(i);
            }
            self.rows_dirty = true;
        }
        if let Some(i) = pick {
            self.select(i, ui.ctx());
            self.scroll_to_selected = false;
        }
    }

    /// 右側: 表示の切り替えと中身
    fn central(&mut self, ui: &mut Ui) {
        let title = match self.view {
            View::Detail => None,
            View::Graph => Some("親子関係の全体図"),
            View::Timeline => Some("時間軸"),
            View::Search => Some("横断検索"),
            View::Images => None,
            View::Verify => Some("改ざんの検出"),
        };
        if let Some(t) = title {
            ui.heading(t);
            ui.add_space(6.0);
        }
        match self.view {
            View::Detail => self.details(ui),
            View::Graph => self.graph_view(ui),
            View::Timeline => self.timeline_view(ui),
            View::Search => self.search_view(ui),
            View::Images => self.image_view(ui),
            View::Verify => self.verify_view(ui),
        }
    }

    fn start_search(&mut self, ctx: &egui::Context) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        let (q, scope, g) = (self.find.clone(), self.find_scope, self.generation);
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(search::search(&snap.dir, &snap, &q, scope));
            ctx.request_repaint();
        });
        self.find_rx = Some((g, rx));
        self.found_kind = None;
    }

    /// 横断検索: 4 つの DB からパス・キー・値・ハッシュ・署名者などで探し、プロセスと対象ごとに並べる
    fn search_view(&mut self, ui: &mut Ui) {
        let Some(snap) = self.snap.clone() else {
            ui.centered_and_justified(|ui| ui.spinner());
            return;
        };
        let mut go = false;
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.find)
                    .hint_text("パス・キー・値・SHA-256・署名者・コマンドライン・接続先 (部分一致)")
                    .desired_width(420.0),
            );
            go |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            go |= ui
                .add_enabled(
                    !self.find.trim().is_empty() && self.find_rx.is_none(),
                    egui::Button::new("検索"),
                )
                .clicked();
            ui.separator();
            let s = &mut self.find_scope;
            ui.checkbox(&mut s.processes, "プロセス");
            ui.checkbox(&mut s.files, "ファイル");
            ui.checkbox(&mut s.registry, "レジストリ");
            ui.checkbox(&mut s.images, "DLL");
            ui.checkbox(&mut s.network, "通信");
            if self.find_rx.is_some() {
                ui.spinner();
                ui.label("検索中…");
            }
        });
        ui.label(
            RichText::new(format!(
                r"表示期間 ({}) の記録から探す。大文字・小文字は区別しない。C:\... の形のパスは \Device\... でも探す",
                self.range.label()
            ))
            .small()
            .weak(),
        );
        if go && !self.find.trim().is_empty() && self.find_rx.is_none() {
            self.start_search(ui.ctx());
        }
        // 読み直した後の結果はプロセスの番号が合わないので出さない
        let Some(res) = self
            .found
            .as_ref()
            .filter(|(g, _)| *g == self.generation)
            .map(|(_, r)| r.clone())
        else {
            if self.found.is_some() && self.find_rx.is_none() {
                ui.label(RichText::new("読み直したので、もう一度検索してください").weak());
            }
            return;
        };
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "「{}」: {} 件 ({:.1} 秒)",
                res.query,
                res.hits.len(),
                res.elapsed.as_secs_f32()
            ));
            ui.separator();
            if ui
                .selectable_label(self.found_kind.is_none(), "すべて")
                .clicked()
            {
                self.found_kind = None;
            }
            for k in [
                search::HitKind::Process,
                search::HitKind::File,
                search::HitKind::Registry,
                search::HitKind::Image,
            ] {
                let n = res.hits.iter().filter(|h| h.kind == k).count();
                if n == 0 {
                    continue;
                }
                let more = if res.truncated.contains(&k) { "+" } else { "" };
                if ui
                    .selectable_label(
                        self.found_kind == Some(k),
                        format!("{} {n}{more}", k.label()),
                    )
                    .clicked()
                {
                    self.found_kind = Some(k);
                }
            }
        });
        for w in &res.warnings {
            ui.colored_label(ui.visuals().warn_fg_color, format!("読めませんでした: {w}"));
        }
        if !res.truncated.is_empty() {
            ui.label(
                RichText::new(format!(
                    "多すぎる種類は {} 件まで (回数の多い順)。語を足して絞ってください",
                    search::HIT_LIMIT
                ))
                .weak(),
            );
        }
        let rows: Vec<&search::Hit> = res
            .hits
            .iter()
            .filter(|h| self.found_kind.is_none_or(|k| h.kind == k))
            .collect();
        if let Some(h) = hits_table(ui, &rows) {
            self.open_hit(&snap, &h, ui.ctx());
        }
    }

    /// 検索結果の行から、そのプロセスの詳細の該当する一覧へ
    fn open_hit(&mut self, snap: &Snapshot, h: &search::Hit, ctx: &egui::Context) {
        let Some(i) = h.proc_ else { return };
        if i >= snap.procs.len() {
            return;
        }
        self.select(i, ctx);
        self.view = View::Detail;
        self.list_mode = ListMode::Grouped;
        self.tab = match h.kind {
            search::HitKind::Process => Tab::Diagram,
            search::HitKind::File => Tab::Files,
            search::HitKind::Registry => Tab::Registry,
            search::HitKind::Image => Tab::Modules,
            search::HitKind::Network => Tab::Network,
        };
        self.filter = if h.kind == search::HitKind::Process {
            String::new()
        } else {
            h.target.clone()
        };
    }

    fn graph_view(&mut self, ui: &mut Ui) {
        let Some(snap) = self.snap.clone() else {
            ui.centered_and_justified(|ui| ui.spinner());
            return;
        };
        // 左が「実行中」なら実行中のものだけで描く
        let alive_only = self.side == Side::Running;
        if self
            .graph
            .as_ref()
            .is_none_or(|(g, a, _)| *g != self.generation || *a != alive_only)
        {
            let g = graph::build(&snap, alive_only);
            // 縦に長すぎる時は全体を収めると字が潰れるので、左上から実寸で見せる
            let view = ui.available_size();
            self.graph_rect = if g.bounds.height() > view.y * 3.0 {
                egui::Rect::from_min_size(g.bounds.min - egui::vec2(10.0, 10.0), view)
            } else {
                g.bounds
            };
            self.graph = Some((self.generation, alive_only, g));
            self.graph_focus = self.selected.is_some();
        }
        let Some((_, _, g)) = &self.graph else { return };
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{}{} 個 (箱 {} 個)。Ctrl+ホイールで拡大・縮小、ドラッグで移動。子のない同名のプロセスは 1 つの箱にまとめる",
                    if alive_only { "実行中のプロセス " } else { "プロセス " },
                    g.node_of.len(),
                    g.nodes.len()
                ))
                .weak(),
            );
            if ui.small_button("全体を表示").clicked() {
                self.graph_rect = g.bounds;
            }
            if self.selected.is_some() && ui.small_button("選んだプロセスへ").clicked() {
                self.graph_focus = true;
            }
        });
        if std::mem::take(&mut self.graph_focus)
            && let Some(r) = self.selected.and_then(|s| {
                let size = ui.available_size();
                graph::focus(g, s, (size.x, size.y))
            })
        {
            self.graph_rect = r;
        }
        let clicked = graph::show(ui, &snap, g, &mut self.graph_rect, self.selected);
        if let Some(c) = clicked {
            self.select(c, ui.ctx());
            // 全体図の中でクリックした時は、見ている範囲を動かさない
            self.graph_focus = false;
        }
    }

    fn timeline_view(&mut self, ui: &mut Ui) {
        if self.rows_dirty {
            self.rebuild_rows();
        }
        let Some(snap) = self.snap.clone() else {
            ui.centered_and_justified(|ui| ui.spinner());
            return;
        };
        let generation = self.generation;
        if self.timeline.as_ref().is_none_or(|(g, _)| *g != generation) {
            self.timeline = Some((generation, timeline::Window::full(&snap)));
        }
        // 操作の数は全期間を一度だけ数えて、拡大しても同じものを使う
        if self.hist.as_ref().is_none_or(|(g, _)| *g != generation)
            && self.hist_rx.as_ref().is_none_or(|(g, _)| *g != generation)
        {
            let w = timeline::Window::full(&snap);
            let (dir, from, to) = (snap.dir.clone(), w.t0 as i64, w.t1 as i64);
            let (tx, rx) = channel();
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let _ = tx.send(data::load_histogram(&dir, from, to, 1200));
                ctx.request_repaint();
            });
            self.hist_rx = Some((generation, rx));
        }
        let hist = self
            .hist
            .as_ref()
            .filter(|(g, _)| *g == generation)
            .map(|(_, h)| h.clone());
        let Some((_, win)) = &mut self.timeline else {
            return;
        };
        let clicked = timeline::show(ui, &snap, &self.rows, win, hist.as_deref(), self.selected);
        if let Some(c) = clicked {
            self.select(c, ui.ctx());
        }
    }

    fn details(&mut self, ui: &mut Ui) {
        let Some(snap) = self.snap.clone() else {
            ui.centered_and_justified(|ui| ui.spinner());
            return;
        };
        let Some(sel) = self.selected else {
            ui.centered_and_justified(|ui| {
                ui.label("左のツリーからプロセスを選んでください");
            });
            return;
        };
        let p = &snap.procs[sel];
        let pal = theme::pal(ui);
        let detail = self
            .detail
            .as_ref()
            .filter(|(i, _)| *i == sel)
            .map(|(_, d)| d.clone());
        // 先祖のパンくず (近い 4 代まで)
        let mut chain = Vec::new();
        let mut cur = p.parent;
        while let Some(c) = cur {
            if chain.len() >= 4 || chain.contains(&c) {
                break;
            }
            chain.push(c);
            cur = snap.procs[c].parent;
        }
        if !chain.is_empty() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if cur.is_some() {
                    ui.label(RichText::new("…  ›").size(12.0).color(pal.weak));
                }
                for &a in chain.iter().rev() {
                    let r = ui.add(
                        egui::Label::new(
                            RichText::new(&snap.procs[a].name)
                                .size(12.0)
                                .color(pal.weak),
                        )
                        .sense(egui::Sense::click()),
                    );
                    let r = r.on_hover_text(snap.procs[a].label());
                    if r.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if r.clicked() {
                        self.select(a, ui.ctx());
                    }
                    ui.label(RichText::new("›").size(12.0).color(pal.weak));
                }
                ui.label(theme::bold(&p.name, 12.0).color(pal.text));
            });
        }
        // 見出し: 名前と札
        ui.horizontal_wrapped(|ui| {
            ui.heading(&p.name);
            theme::badge(ui, format!("PID {}", p.pid), theme::Tone::Plain);
            if p.elevated {
                theme::badge(ui, "管理者", theme::Tone::Danger);
            }
            if let Some(il) = p.integrity {
                theme::badge(ui, il, theme::Tone::Plain);
            }
            if let Some(u) = &p.user {
                theme::badge(ui, u.as_str(), theme::Tone::Plain);
            }
            if p.alive {
                theme::badge(ui, "実行中", theme::Tone::Net);
            } else if p.end.is_some() {
                theme::badge(ui, "終了", theme::Tone::Plain);
            }
        });
        ui.label(RichText::new(&p.image).monospace().color(pal.weak));
        if let Some(c) = &p.cmdline {
            ui.label(
                RichText::new(diagram::clip(c, 400))
                    .monospace()
                    .color(pal.weak),
            );
        }
        let mut times = format!("開始 {}", p.start_text);
        if let Some(e) = &p.end_text {
            times.push_str(&format!("   終了 {e}"));
            if let Some(s) = p.exit_status {
                times.push_str(&format!("   終了コード 0x{:X}", s as i32 as u32));
            }
        }
        match p.origin {
            data::Origin::Earlier => times.push_str("   (サービスより前から動いていた)"),
            data::Origin::Unknown => times.push_str("   (開始時刻不明)"),
            data::Origin::Logged => {}
        }
        if p.context {
            times.push_str("   (表示期間より前に起動)");
        }
        ui.label(RichText::new(times).size(12.5).color(pal.weak));
        ui.add_space(8.0);

        // 数字のカード
        let icmp_err = detail.as_ref().map_or(0, |d| {
            d.flows.iter().filter(|f| !f.icmp_errors.is_empty()).count()
        });
        let run = match p.end {
            Some(e) if p.origin == data::Origin::Logged => {
                let secs = (e - p.start) as f64 / data::FILETIME_SEC as f64;
                duration_text(secs)
            }
            _ if p.alive => ("実行中".to_owned(), String::new()),
            _ => ("—".to_owned(), String::new()),
        };
        let cards = [
            ("実行時間", run.0, run.1, None),
            (
                "ファイル / レジストリ",
                theme::short_count(p.files),
                format!("/ {}", theme::short_count(p.regs)),
                None,
            ),
            ("DLL", theme::short_count(p.images), String::new(), None),
            (
                "通信",
                theme::short_count(p.nets),
                if icmp_err > 0 {
                    format!("ICMP のエラー {icmp_err}")
                } else {
                    String::new()
                },
                (icmp_err > 0).then_some(theme::Tone::Warn),
            ),
        ];
        let gap = 10.0;
        let cw = ((ui.available_width() - gap * 3.0) / 4.0).max(120.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for (t, v, n, tone) in &cards {
                theme::card(ui, cw, t, v, n, *tone);
            }
        });
        ui.add_space(10.0);

        theme::panel_frame(ui).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            self.detail_tabs(ui, &snap, sel, detail.as_ref());
        });
    }

    /// 詳細の下半分: タブと中身 (見出し付きの枠の中)
    fn detail_tabs(
        &mut self,
        ui: &mut Ui,
        snap: &Arc<Snapshot>,
        sel: usize,
        detail: Option<&Arc<Detail>>,
    ) {
        let p = &snap.procs[sel];
        let detail = detail.cloned();
        let n = |f: fn(&Detail) -> usize| detail.as_deref().map_or(0, f);
        ui.horizontal(|ui| {
            let items = [
                (Tab::Diagram, "関係図".to_owned()),
                (Tab::Targets, "操作の対象".to_owned()),
                (Tab::Files, format!("ファイル {}", n(|d| d.files.len()))),
                (Tab::Registry, format!("レジストリ {}", n(|d| d.regs.len()))),
                (Tab::Modules, format!("DLL {}", n(|d| d.modules.len()))),
                (Tab::Network, {
                    // 同じイメージをまとめて見ている時は、その数
                    let key = (self.generation, p.image.to_lowercase());
                    match &self.image_net {
                        Some((k, _, d)) if self.net_scope == NetScope::Image && *k == key => {
                            format!("通信 {} (同じイメージ)", d.flows.len())
                        }
                        _ => format!("通信 {}", n(|d| d.flows.len())),
                    }
                }),
            ];
            theme::segmented(ui, &mut self.tab, &items);
            if self.detail_rx.is_some() {
                ui.spinner();
            }
        });
        if matches!(
            self.tab,
            Tab::Files | Tab::Registry | Tab::Modules | Tab::Network
        ) {
            ui.horizontal(|ui| {
                if matches!(self.tab, Tab::Files | Tab::Registry | Tab::Network) {
                    let items = [
                        (ListMode::Grouped, "対象ごと".to_owned()),
                        (ListMode::Timeline, "時系列".to_owned()),
                    ];
                    theme::segmented(ui, &mut self.list_mode, &items);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text(if self.tab == Tab::Network {
                            "🔍 名前・IP で絞り込み"
                        } else {
                            "🔍 パス・キーで絞り込み"
                        })
                        .margin(egui::Margin::symmetric(8, 5))
                        .desired_width(280.0),
                );
                if !self.filter.is_empty() && ui.small_button("×").clicked() {
                    self.filter.clear();
                }
            });
        }
        ui.add_space(2.0);
        if let Some(d) = &detail {
            for w in &d.warnings {
                ui.colored_label(ui.visuals().warn_fg_color, w);
            }
            if d.truncated
                && matches!(self.tab, Tab::Files | Tab::Registry | Tab::Network)
                && self.list_mode == ListMode::Timeline
            {
                ui.label(
                    RichText::new(format!("時系列は先頭 {} 件まで表示", data::DETAIL_LIMIT)).weak(),
                );
            }
        }
        ui.add_space(4.0);
        match self.tab {
            Tab::Diagram => {
                let scroll = std::mem::take(&mut self.scroll_diagram);
                let clicked = egui::ScrollArea::both()
                    .id_salt("tree_diagram")
                    .auto_shrink(false)
                    .show(ui, |ui| match &self.layout {
                        Some((i, l)) if *i == sel => diagram::show(ui, snap, l, scroll),
                        _ => None,
                    })
                    .inner;
                if let Some(c) = clicked
                    && c != sel
                {
                    self.select(c, ui.ctx());
                }
            }
            Tab::Targets => {
                op_bars(ui, detail.as_deref());
                if let Some(d) = &detail {
                    let clicked = egui::ScrollArea::both()
                        .id_salt("targets_diagram")
                        .auto_shrink(false)
                        .show(ui, |ui| diagram::show_targets(ui, p, d))
                        .inner;
                    // 対象をクリック → その対象の操作を時系列で
                    if let Some(name) = clicked {
                        self.tab = if d.files.iter().any(|t| t.name == name) {
                            Tab::Files
                        } else {
                            Tab::Registry
                        };
                        self.list_mode = ListMode::Timeline;
                        self.filter = name;
                    }
                }
            }
            Tab::Network => {
                if let Some(d) = &detail {
                    self.network_tab(ui, p, d);
                }
            }
            Tab::Modules => {
                if let Some(d) = &detail {
                    let q = self.filter.to_lowercase();
                    let rows: Vec<&data::Module> = d
                        .modules
                        .iter()
                        .filter(|m| q.is_empty() || m.path.to_lowercase().contains(&q))
                        .collect();
                    modules_table(ui, &rows);
                }
            }
            Tab::Files | Tab::Registry => {
                if let Some(d) = &detail {
                    let q = self.filter.to_lowercase();
                    let keep = |s: &str| q.is_empty() || s.to_lowercase().contains(&q);
                    let files = self.tab == Tab::Files;
                    let (targets, ops) = if files {
                        (&d.files, &d.file_ops)
                    } else {
                        (&d.regs, &d.reg_ops)
                    };
                    let what = if files { "ファイル" } else { "キー" };

                    let picked = match self.list_mode {
                        ListMode::Grouped => {
                            let rows: Vec<&Target> =
                                targets.iter().filter(|t| keep(&t.name)).collect();
                            targets_table(ui, what, &rows)
                        }
                        ListMode::Timeline => {
                            let rows: Vec<&Op> = ops.iter().filter(|o| keep(&o.target)).collect();
                            ops_table(
                                ui,
                                if files {
                                    "ファイル"
                                } else {
                                    "キー : 値"
                                },
                                &rows,
                            )
                        }
                    };
                    if let Some(path) = picked {
                        self.open_hash_history(&path);
                    }
                }
            }
        }
    }
}

impl App {
    /// 通信タブ: 相手ごと / 時系列の一覧と、Wireshark 用の書き出し
    fn network_tab(&mut self, ui: &mut Ui, p: &data::Proc, d: &Detail) {
        // このプロセスだけか、同じイメージ (実行ファイル) のすべてのプロセスか
        let same: Vec<usize> = self.snap.as_ref().map_or_else(Vec::new, |s| {
            s.procs
                .iter()
                .enumerate()
                .filter(|(_, q)| !p.image.is_empty() && q.image.eq_ignore_ascii_case(&p.image))
                .map(|(i, _)| i)
                .collect()
        });
        ui.horizontal(|ui| {
            let items = [
                (NetScope::Process, "このプロセス".to_owned()),
                (
                    NetScope::Image,
                    format!("同じイメージのすべて ({} プロセス)", same.len()),
                ),
            ];
            if theme::segmented(ui, &mut self.net_scope, &items) {
                self.peer = None;
            }
            if self.net_scope == NetScope::Image {
                if !p.image.is_empty()
                    && ui
                        .small_button("イメージの画面で開く")
                        .on_hover_text("左端の「イメージ」で、この実行ファイルの通信とプロセスの一覧を見る")
                        .clicked()
                {
                    self.open_image(&p.image);
                }
                ui.label(RichText::new(&p.image).monospace().weak())
                    .on_hover_text(
                        "表示期間内に、この実行ファイルで動いたすべてのプロセスの通信をまとめて出す \
                         (パスの大文字・小文字は区別しない)",
                    );
            }
        });
        let image_d;
        let d = if self.net_scope == NetScope::Image {
            let key: ImageKey = (self.generation, p.image.to_lowercase());
            let ready = self
                .image_net
                .as_ref()
                .filter(|(k, _, _)| *k == key)
                .map(|(_, _, d)| d.clone());
            match ready {
                Some(x) => {
                    image_d = x;
                    if image_d.truncated {
                        ui.label(
                            RichText::new(format!("先頭 {} 通信まで表示", data::DETAIL_LIMIT))
                                .weak(),
                        );
                    }
                    &*image_d
                }
                None => {
                    if self.image_net_rx.as_ref().is_none_or(|(k, _, _)| *k != key) {
                        self.load_image_net(ui.ctx(), key, same);
                    }
                    ui.spinner();
                    return;
                }
            }
        } else {
            d
        };
        let show_proc = self.net_scope == NetScope::Image;
        let tag = if show_proc {
            "all".to_owned()
        } else {
            p.pid.to_string()
        };
        self.net_lists(ui, d, show_proc, &p.name, &tag);
    }

    /// 通信の一覧 (相手ごと / 時系列)、Wireshark 用の書き出し、選んだ相手の詳しい情報。
    /// `name` と `tag` は書き出すファイルの名前に使う
    fn net_lists(&mut self, ui: &mut Ui, d: &Detail, show_proc: bool, name: &str, tag: &str) {
        let q = self.filter.to_lowercase();
        let keep = |s: &str| s.to_lowercase().contains(&q);
        let flows: Vec<&data::NetFlow> = d
            .flows
            .iter()
            .filter(|f| {
                q.is_empty()
                    || f.name().is_some_and(keep)
                    || f.dns_name.as_deref().is_some_and(keep)
                    || keep(&f.remote())
            })
            .collect();
        ui.horizontal(|ui| {
            let ids: Vec<i64> = flows.iter().map(|f| f.id).collect();
            let r = ui
                .add_enabled(
                    !ids.is_empty() && self.export_rx.is_none(),
                    egui::Button::new(format!("Wireshark 用に書き出す ({} 通信)", ids.len())),
                )
                .on_hover_text(
                    "表示している通信を pcapng に書き出す (ダウンロード フォルダ)。\n\
                     IP / TCP / UDP のヘッダは記録から作ったもの。\n\
                     各通信の最初のパケットのコメントにプロセスと名前を入れる",
                );
            if r.clicked() {
                self.export_pcap(ui.ctx(), name, tag, ids);
            }
            if self.export_rx.is_some() {
                ui.spinner();
            }
            if let Some((msg, path)) = &self.export_msg {
                ui.label(RichText::new(msg).small());
                if let Some(path) = path
                    && ui.small_button("フォルダを開く").clicked()
                {
                    let _ = std::process::Command::new("explorer.exe")
                        .arg(format!("/select,{}", path.display()))
                        .spawn();
                }
            }
        });
        // 相手を選んでいたら、一覧は上半分にして下に詳しい情報を出す
        let max_h = if self.peer.is_some() {
            (ui.available_height() * 0.45).max(120.0)
        } else {
            800.0
        };
        let selected = self.peer.as_ref().map(|(t, _)| t.clone());
        let picked = match self.list_mode {
            ListMode::Grouped => {
                let hosts =
                    data::group_hosts(&flows.iter().map(|f| (*f).clone()).collect::<Vec<_>>());
                hosts_table(ui, &hosts, max_h, selected.as_deref(), show_proc)
            }
            ListMode::Timeline => flows_table(ui, &flows, max_h, selected.as_deref(), show_proc),
        };
        if let Some(t) = picked {
            if selected.as_deref() == Some(t.as_str()) {
                self.peer = None;
            } else {
                self.load_peer(ui.ctx(), t);
            }
        }
        self.peer_panel(ui);
    }

    /// 同じイメージのプロセスの通信を別スレッドで読み、各通信に「名前 (PID)」を付ける
    fn load_image_net(&mut self, ctx: &egui::Context, key: ImageKey, procs: Vec<usize>) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        let mut ids = Vec::new();
        let mut names: HashMap<i64, String> = HashMap::new();
        for &i in &procs {
            let q = &snap.procs[i];
            for &id in &q.net_ids {
                ids.push(id);
                names.insert(id, format!("{} ({})", q.name, q.pid));
            }
        }
        let (dir, from) = (snap.dir.clone(), snap.from);
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut d = if ids.is_empty() {
                Detail::default()
            } else {
                data::load_detail(&dir, from, &[], &[], &[], &ids)
            };
            for f in &mut d.flows {
                f.process = names.get(&f.process_id).cloned();
            }
            d.hosts = data::group_hosts(&d.flows);
            let _ = tx.send(d);
            ctx.request_repaint();
        });
        self.image_net_rx = Some((key, procs.len(), rx));
    }

    /// 相手 (名前か IP) について network.db に分かっていることを別スレッドで読む
    fn load_peer(&mut self, ctx: &egui::Context, target: String) {
        let Some(snap) = &self.snap else { return };
        let db = snap.dir.join("network.db");
        self.peer = Some((target.clone(), None));
        // 前の相手でその場で調べた結果は捨てる (調べ中のものは残す)
        self.rdap_live
            .retain(|(t, _, r)| *t == target || r.is_none());
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = data::peer_report(&db, &target);
            let _ = tx.send((target, r));
            ctx.request_repaint();
        });
        self.peer_rx = Some(rx);
    }

    /// アドレスの持ち主をその場で RDAP に問い合わせる (別スレッド。結果は保存しない)
    fn lookup_rdap(&mut self, ctx: &egui::Context, target: String, addr: String) {
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
            return;
        };
        self.rdap_live
            .retain(|(t, a, _)| !(*t == target && *a == addr));
        self.rdap_live.push((target.clone(), addr.clone(), None));
        let client = self.rdap.clone();
        let tx = self.rdap_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            // 問い合わせは 1 つずつ (間隔と回数の上限を守る)
            let r = client
                .lock()
                .map_err(|_| "RDAP client is broken".to_string())
                .and_then(|mut c| c.lookup(ip).map_err(|e| skip_text(&e)))
                .map(|r| {
                    format!(
                        ";; owner of {addr} (RDAP now from the viewer, not saved; HTTP {}, {})\n{}",
                        r.status,
                        r.url,
                        r.summary()
                    )
                });
            let _ = tx.send((target, addr, r));
            ctx.request_repaint();
        });
    }

    /// 選んだ相手の詳しい情報 (DNS の各レコード・IP の持ち主・TLS 証明書・通信したプロセス)
    fn peer_panel(&mut self, ui: &mut Ui) {
        let Some((target, info)) = &self.peer else {
            return;
        };
        let target = target.clone();
        ui.separator();
        let (mut close, mut timeline) = (false, false);
        let mut ask: Option<String> = None;
        ui.horizontal(|ui| {
            ui.strong(format!("相手の詳しい情報: {target}"))
                .on_hover_text(
                    "DNS の応答 (Windows が受け取ったものと xtrace が問い合わせたもの)、\n\
                     IP アドレスの持ち主 (RDAP)、TLS の証明書、この相手と通信したプロセス。\n\
                     どのプロセスの通信かに関係なく、記録全体から集める",
                );
            if self.list_mode == ListMode::Grouped
                && ui.small_button("この相手との通信を時系列で").clicked()
            {
                timeline = true;
            }
            if let Some(Ok(rep)) = info
                && ui.small_button("コピー").clicked()
            {
                let mut t = String::new();
                for (_, _, r) in self.rdap_live.iter().filter(|e| e.0 == target) {
                    if let Some(Ok(s)) = r {
                        t += s;
                        t.push('\n');
                    }
                }
                t += &rep.text;
                ui.ctx().copy_text(t);
            }
            if ui.small_button("閉じる").clicked() {
                close = true;
            }
        });
        // その場で RDAP に問い合わせるボタン (アドレスごと)
        if let Some(Ok(rep)) = info
            && !rep.addrs.is_empty()
        {
            ui.horizontal_wrapped(|ui| {
                ui.label("持ち主を RDAP で今調べる:").on_hover_text(
                    "IANA の一覧で、そのアドレスを持つ RIR (ARIN / RIPE NCC / APNIC / LACNIC / AFRINIC) の\n\
                     RDAP に問い合わせる。相手の IP アドレスを RIR に送る。\n\
                     結果は画面に出すだけで保存しない (組織・範囲・国・AS だけで、担当者の連絡先は出さない)。\n\
                     2 秒に 1 回、このビューアから 24 時間に 100 回まで",
                );
                for a in rep.addrs.iter().take(8) {
                    let global = a
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(xtrace_rdap::is_global);
                    let busy = self
                        .rdap_live
                        .iter()
                        .any(|(t, x, r)| *t == target && x == a && r.is_none());
                    let r = ui
                        .add_enabled(global && !busy, egui::Button::new(a).small())
                        .on_disabled_hover_text(if busy {
                            "調べています"
                        } else {
                            "プライベートなど、RDAP に登録されていないアドレス"
                        });
                    if r.clicked() {
                        ask = Some(a.clone());
                    }
                }
                if let Some((_, Ok(s))) = &self.rdap_status {
                    ui.label(
                        RichText::new(format!(
                            "(24 時間で このマシン {} / {} 回、ビューアから {} / {} 回)",
                            s.used,
                            xtrace_rdap::DAILY_MAX,
                            s.viewer_used,
                            xtrace_rdap::VIEWER_DAILY_MAX
                        ))
                        .small()
                        .weak(),
                    )
                    .on_hover_text("サービスと、開いているすべてのビューアの合計");
                }
                if self.rdap_live.iter().any(|e| e.2.is_none()) {
                    ui.spinner();
                }
            });
        }
        match info {
            None => {
                ui.spinner();
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).weak());
            }
            Some(Ok(rep)) => {
                let live: Vec<String> = self
                    .rdap_live
                    .iter()
                    .filter(|e| e.0 == target)
                    .filter_map(|(_, a, r)| match r {
                        Some(Ok(s)) => Some(s.clone()),
                        Some(Err(e)) => Some(format!(";; owner of {a}: not looked up now ({e})\n")),
                        None => None,
                    })
                    .collect();
                egui::ScrollArea::both()
                    .id_salt("peer")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for s in &live {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(s.trim_end())
                                        .monospace()
                                        .color(ui.visuals().strong_text_color()),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        }
                        if !live.is_empty() {
                            ui.add_space(6.0);
                        }
                        ui.add(
                            egui::Label::new(RichText::new(&rep.text).monospace())
                                .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    });
            }
        }
        if let Some(a) = ask {
            self.lookup_rdap(ui.ctx(), target.clone(), a);
        }
        if timeline {
            self.list_mode = ListMode::Timeline;
            self.filter = target.clone();
        }
        if close {
            self.peer = None;
        }
    }

    fn export_pcap(&mut self, ctx: &egui::Context, name: &str, tag: &str, ids: Vec<i64>) {
        let Some(snap) = &self.snap else { return };
        let db = snap.dir.join("network.db");
        let downloads = std::env::var_os("USERPROFILE")
            .map(|h| PathBuf::from(h).join("Downloads"))
            .filter(|d| d.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let stem = name
            .trim_end_matches(".exe")
            .replace(|c: char| !c.is_alphanumeric() && c != '-', "_");
        let out = downloads.join(format!("xtrace-{stem}-{tag}-{stamp}.pcapng"));
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| -> Result<_, String> {
                let c = data::open(&db).map_err(|e| e.to_string())?;
                let f =
                    std::fs::File::create(&out).map_err(|e| format!("{}: {e}", out.display()))?;
                let mut w = std::io::BufWriter::new(f);
                let s = xtrace_pcap::export(&c, &ids, &mut w).map_err(|e| e.to_string())?;
                Ok((out, s))
            })();
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        self.export_msg = None;
        self.export_rx = Some(rx);
    }
}

/// 相手ごとの通信。相手をクリックしたらその名前 (無ければ IP) を返す
fn hosts_table(
    ui: &mut Ui,
    rows: &[data::Host],
    max_h: f32,
    selected: Option<&str>,
    show_proc: bool,
) -> Option<String> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    ui.style_mut().interaction.selectable_labels = false;
    if rows.is_empty() {
        ui.label(RichText::new("表示期間内に通信の記録はありません").weak());
        return None;
    }
    let mut picked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .max_scroll_height(max_h)
        .column(Column::initial(240.0).clip(true))
        .column(Column::initial(150.0).clip(true))
        .column(Column::initial(100.0).clip(true))
        .column(Column::auto().at_least(36.0))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .columns(Column::initial(200.0).clip(true), usize::from(show_proc))
        .column(Column::remainder().at_least(170.0))
        .header(theme::HEAD_H, |mut h| {
            let heads = [
                "相手 (名前)",
                "IP",
                "宛先",
                "回数",
                "送信",
                "受信",
                "保存",
                "プロセス",
                "最初",
            ];
            for t in heads.into_iter().filter(|t| show_proc || *t != "プロセス") {
                h.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let h = &rows[row.index()];
                row.set_selected(selected == Some(h.name.as_str()));
                row.col(|ui| {
                    let t = RichText::new(&h.name).monospace();
                    ui.label(if h.unnamed { t.weak() } else { t })
                        .on_hover_text(if h.unnamed {
                            format!("{}\n(名前が分からない相手)", h.name)
                        } else {
                            h.name.clone()
                        });
                });
                row.col(|ui| {
                    let a = h.addrs.join(", ");
                    ui.label(RichText::new(&a).monospace())
                        .on_hover_text(h.addrs.join("\n"));
                });
                row.col(|ui| {
                    ui.label(h.ports.join(", "));
                });
                row.col(|ui| {
                    ui.label(h.count.to_string());
                });
                for b in [h.bytes_out, h.bytes_in, h.captured] {
                    row.col(|ui| {
                        ui.label(data::bytes(b));
                    });
                }
                if show_proc {
                    row.col(|ui| {
                        let n = h.processes.len();
                        let t = match n {
                            0 => String::new(),
                            1 => h.processes[0].clone(),
                            _ => format!("{} ほか {} 個", h.processes[0], n - 1),
                        };
                        ui.label(t).on_hover_text(h.processes.join(
                            "
",
                        ));
                    });
                }
                row.col(|ui| {
                    ui.label(&h.first)
                        .on_hover_text(format!("最初 {}\n最後 {}", h.first, h.last));
                });
                if row.response().clicked() {
                    picked = Some(h.name.clone());
                }
            });
        });
    picked
}

/// Ctrl+K の窓の 1 行
enum PaletteItem {
    /// すべての DB を横断検索する
    SearchAll,
    /// プロセスを選ぶ
    Proc(usize),
    /// 横断検索の結果を開く
    Hit(search::Hit),
    /// 横断検索の画面で全部見る
    ShowAll,
}

impl App {
    /// Ctrl+K の検索の窓: 打つたびにプロセスを絞り、Enter ですべての DB を横断検索する
    fn command_palette(&mut self, ctx: &egui::Context) {
        let Some(snap) = self.snap.clone() else {
            self.palette.open = false;
            return;
        };
        let p = theme::pal_ctx(ctx);
        let q = self.palette.query.trim().to_owned();
        let ql = q.to_lowercase();
        // 横断検索の結果 (今の語と同じもの)
        let found = self
            .found
            .as_ref()
            .filter(|(g, r)| *g == self.generation && r.query.trim() == q)
            .map(|(_, r)| r.clone());
        let mut items = Vec::new();
        if !q.is_empty() && found.is_none() {
            items.push(PaletteItem::SearchAll);
        }
        if !q.is_empty() {
            let mut procs: Vec<usize> = (0..snap.procs.len())
                .filter(|&i| {
                    let pr = &snap.procs[i];
                    pr.name.to_lowercase().contains(&ql)
                        || pr.pid.to_string() == ql
                        || pr
                            .cmdline
                            .as_deref()
                            .is_some_and(|c| c.to_lowercase().contains(&ql))
                })
                .collect();
            // 実行中を先に、新しい順
            procs.sort_by_key(|&i| (!snap.procs[i].alive, std::cmp::Reverse(snap.procs[i].start)));
            items.extend(procs.into_iter().take(6).map(PaletteItem::Proc));
        }
        if let Some(r) = &found {
            for k in [
                search::HitKind::File,
                search::HitKind::Registry,
                search::HitKind::Image,
                search::HitKind::Network,
            ] {
                items.extend(
                    r.hits
                        .iter()
                        .filter(|h| h.kind == k)
                        .take(3)
                        .cloned()
                        .map(PaletteItem::Hit),
                );
            }
            if !r.hits.is_empty() {
                items.push(PaletteItem::ShowAll);
            }
        }
        let n = items.len();
        let (up, down, enter, esc) = ctx.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        });
        if n > 0 {
            if down {
                self.palette.cursor = (self.palette.cursor + 1) % n;
            }
            if up {
                self.palette.cursor = (self.palette.cursor + n - 1) % n;
            }
        }
        self.palette.cursor = self.palette.cursor.min(n.saturating_sub(1));
        let mut chosen = enter.then_some(self.palette.cursor).filter(|&c| c < n);

        let modal = egui::Modal::new(egui::Id::unique("palette"))
            .backdrop_color(egui::Color32::from_black_alpha(70))
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(egui::CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(0))
                    .shadow(egui::Shadow {
                        offset: [0, 12],
                        blur: 40,
                        spread: 0,
                        color: egui::Color32::from_black_alpha(60),
                    }),
            )
            .area(
                egui::Area::new(egui::Id::unique("palette_area"))
                    .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 90.0))
                    .order(egui::Order::Foreground),
            );
        let resp = modal.show(ctx, |ui| {
            ui.set_width(600.0);
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("🔍").size(16.0).color(p.weak));
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.palette.query)
                                .hint_text("プロセス名・パス・キー・IP・ハッシュ…")
                                .frame(egui::Frame::NONE)
                                .font(egui::FontId::proportional(16.0))
                                .desired_width(ui.available_width() - 50.0),
                        );
                        if std::mem::take(&mut self.palette.focus) {
                            r.request_focus();
                        }
                        if r.changed() {
                            self.palette.cursor = 0;
                        }
                        theme::kbd(ui, "Esc");
                    });
                });
            ui.add(egui::Separator::default().spacing(0.0));
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(6, 6))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    if q.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "  打つとプロセスを絞り込み、Enter でファイル・レジストリ・DLL・通信の記録も探します",
                            )
                            .size(12.5)
                            .color(p.weak),
                        );
                        ui.add_space(8.0);
                        return;
                    }
                    let mut group = "";
                    for (idx, it) in items.iter().enumerate() {
                        let g = match it {
                            PaletteItem::SearchAll | PaletteItem::ShowAll => "",
                            PaletteItem::Proc(_) => "プロセス",
                            PaletteItem::Hit(h) => h.kind.label(),
                        };
                        if !g.is_empty() && g != group {
                            group = g;
                            ui.add_space(4.0);
                            ui.label(RichText::new(format!("  {g}")).size(11.0).color(p.weak));
                            ui.add_space(2.0);
                        }
                        let (main, sub, right) = match it {
                            PaletteItem::SearchAll => (
                                format!("「{q}」をすべての DB で探す"),
                                if self.find_rx.is_some() { "探しています…".to_owned() } else { String::new() },
                                "Enter".to_owned(),
                            ),
                            PaletteItem::ShowAll => (
                                "横断検索の画面ですべての結果を見る".to_owned(),
                                found.as_ref().map_or(String::new(), |r| format!("{} 件", r.hits.len())),
                                String::new(),
                            ),
                            PaletteItem::Proc(i) => {
                                let pr = &snap.procs[*i];
                                (
                                    format!("{}  {}", pr.name, pr.pid),
                                    pr.start_text.clone(),
                                    if pr.alive { "実行中".to_owned() } else { String::new() },
                                )
                            }
                            PaletteItem::Hit(h) => (
                                diagram::clip(&h.target, 70),
                                format!("{}  {}", h.process, h.what),
                                format!("{} 回", h.count),
                            ),
                        };
                        let on = idx == self.palette.cursor;
                        let w = ui.available_width();
                        let (rect, r) = ui.allocate_exact_size(egui::vec2(w, 34.0), egui::Sense::click());
                        if r.hovered() && ui.input(|i| i.pointer.delta() != egui::Vec2::ZERO) {
                            self.palette.cursor = idx;
                        }
                        if on {
                            ui.painter().rect_filled(rect, egui::CornerRadius::same(8), p.sel_bg);
                        }
                        let fg = if on { p.sel_fg } else { p.text };
                        // 右端の補足を先に置き、名前と説明はその手前で切る
                        let painter = ui.painter_at(rect);
                        let cy = rect.center().y;
                        let rg = painter.layout_no_wrap(right, egui::FontId::proportional(11.5), p.weak);
                        let right_x = rect.right() - 12.0 - rg.size().x;
                        painter.galley(egui::pos2(right_x, cy - rg.size().y / 2.0), rg, p.weak);
                        let clip = painter.with_clip_rect(egui::Rect::from_min_max(
                            rect.min,
                            egui::pos2(right_x - 10.0, rect.bottom()),
                        ));
                        let mg = clip.layout_no_wrap(main, egui::FontId::proportional(13.5), fg);
                        let mw = mg.size().x;
                        clip.galley(egui::pos2(rect.left() + 12.0, cy - mg.size().y / 2.0), mg, fg);
                        clip.text(
                            egui::pos2(rect.left() + 22.0 + mw, cy),
                            egui::Align2::LEFT_CENTER,
                            sub,
                            egui::FontId::proportional(11.5),
                            p.weak,
                        );
                        if r.clicked() {
                            chosen = Some(idx);
                        }
                    }
                    if items.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("  見つかりません").size(12.5).color(p.weak));
                        ui.add_space(6.0);
                    }
                });
            ui.add(egui::Separator::default().spacing(0.0));
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let hint = |ui: &mut Ui, k: &str, t: &str| {
                            theme::kbd(ui, k);
                            ui.label(RichText::new(t).size(11.5).color(p.weak));
                            ui.add_space(8.0);
                        };
                        hint(ui, "↑↓", "選ぶ");
                        hint(ui, "Enter", "開く");
                        hint(ui, "Esc", "閉じる");
                        ui.label(
                            RichText::new(format!("表示期間: {}", self.range.label()))
                                .size(11.5)
                                .color(p.weak),
                        );
                    });
                });
        });
        if esc || resp.should_close() {
            self.palette.open = false;
            return;
        }
        let Some(c) = chosen else { return };
        match &items[c] {
            PaletteItem::SearchAll => {
                if self.find_rx.is_none() {
                    self.find = q;
                    self.start_search(ctx);
                }
            }
            PaletteItem::ShowAll => {
                self.find = q;
                self.view = View::Search;
                self.palette.open = false;
            }
            PaletteItem::Proc(i) => {
                let i = *i;
                self.select(i, ctx);
                self.view = View::Detail;
                self.palette.open = false;
            }
            PaletteItem::Hit(h) => {
                let h = h.clone();
                self.open_hit(&snap, &h, ctx);
                self.palette.open = false;
            }
        }
    }
}

/// 左の一覧の 1 行をクリックした結果
enum RowClick {
    None,
    /// 開閉の印
    Toggle,
    /// 行
    Pick,
}

/// 左の一覧の 1 行: 開閉の印・名前・PID と、右端に F / R / N の札
fn proc_row(
    ui: &mut Ui,
    p: &data::Proc,
    depth: usize,
    flat: bool,
    open: bool,
    selected: bool,
    (files, regs): (u64, u64),
) -> RowClick {
    let pal = theme::pal(ui);
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), egui::Sense::click());
    if !ui.is_rect_visible(rect) {
        return RowClick::None;
    }
    let painter = ui.painter_at(rect);
    let bg = if selected {
        pal.sel_bg
    } else if resp.hovered() {
        pal.field
    } else {
        Color32::TRANSPARENT
    };
    painter.rect_filled(
        rect.shrink2(egui::vec2(0.0, 1.5)),
        egui::CornerRadius::same(8),
        bg,
    );
    let cy = rect.center().y;
    // 深い木でも名前が残るよう字下げは控えめにする
    let x0 = rect.left() + 4.0 + depth as f32 * 12.0;
    let has_kids = !flat && !p.children.is_empty();
    let chev = egui::Rect::from_min_size(egui::pos2(x0, rect.top()), egui::vec2(18.0, 30.0));
    if has_kids {
        painter.text(
            chev.center(),
            egui::Align2::CENTER_CENTER,
            if open { "▾" } else { "▸" },
            egui::FontId::proportional(18.0),
            pal.weak,
        );
    }
    // 右端の札 (右から N, R, F)
    let mut right = rect.right() - 6.0;
    for (n, tone, show) in [
        (p.nets, theme::Tone::Net, p.nets > 0),
        (regs, theme::Tone::Reg, regs > 0),
        (files, theme::Tone::File, files > 0),
    ] {
        if show {
            let letter = match tone {
                theme::Tone::Net => "N",
                theme::Tone::Reg => "R",
                _ => "F",
            };
            let text = format!("{letter} {}", theme::short_count(n));
            right = theme::paint_badge(&painter, pal, right, cy, text, tone) - 4.0;
        }
    }
    // 名前と PID (札に重なる分は切る)
    let name_color = if selected {
        pal.sel_fg
    } else if p.alive {
        pal.text
    } else {
        pal.weak
    };
    let font = if selected {
        egui::FontId::new(13.5, egui::FontFamily::Name("bold".into()))
    } else {
        egui::FontId::proportional(13.5)
    };
    // 管理者 (昇格済み) は名前の左に赤い点
    if p.elevated {
        painter.circle_filled(egui::pos2(x0 + 22.0, cy), 2.5, pal.danger_fg);
    }
    let name_rect = egui::Rect::from_min_max(
        egui::pos2(x0 + 28.0, rect.top()),
        egui::pos2(right - 4.0, rect.bottom()),
    );
    let clip = painter.with_clip_rect(name_rect);
    let galley = clip.layout_no_wrap(p.name.clone(), font, name_color);
    let name_w = galley.size().x;
    clip.galley(
        egui::pos2(name_rect.left(), cy - galley.size().y / 2.0),
        galley,
        name_color,
    );
    clip.text(
        egui::pos2(name_rect.left() + name_w + 6.0, cy),
        egui::Align2::LEFT_CENTER,
        p.pid.to_string(),
        egui::FontId::proportional(11.5),
        pal.weak,
    );
    let click = if resp.clicked() {
        if has_kids
            && resp
                .interact_pointer_pos()
                .is_some_and(|pos| chev.contains(pos))
        {
            RowClick::Toggle
        } else {
            RowClick::Pick
        }
    } else if resp.double_clicked() && has_kids {
        RowClick::Toggle
    } else {
        RowClick::None
    };
    resp.on_hover_text(format!(
        "{} ({})\n{}\n開始 {}{}{}",
        p.name,
        p.pid,
        p.image,
        p.start_text,
        match &p.end_text {
            Some(e) => format!("\n終了 {e}"),
            None if p.alive => "\n実行中".to_owned(),
            None => "\n終了の記録なし".to_owned(),
        },
        if files + regs + p.nets > 0 {
            format!("\nファイル {files} / レジストリ {regs} / 通信 {}", p.nets)
        } else {
            String::new()
        }
    ));
    click
}

/// 通信を時系列で。行をクリックしたら相手の IP を返す
fn flows_table(
    ui: &mut Ui,
    rows: &[&data::NetFlow],
    max_h: f32,
    selected: Option<&str>,
    show_proc: bool,
) -> Option<String> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    ui.style_mut().interaction.selectable_labels = false;
    if rows.is_empty() {
        ui.label(RichText::new("ありません").weak());
        return None;
    }
    let mut picked = None;
    let weak = ui.visuals().weak_text_color();
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .max_scroll_height(max_h)
        .column(Column::exact(170.0))
        .columns(Column::initial(160.0).clip(true), usize::from(show_proc))
        .column(Column::exact(36.0))
        .column(Column::exact(50.0))
        .column(Column::initial(220.0).clip(true))
        .column(Column::initial(180.0).clip(true))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::remainder().clip(true))
        .header(theme::HEAD_H, |mut h| {
            let heads = [
                "開始",
                "プロセス",
                "向き",
                "",
                "相手 (名前)",
                "相手の IP:ポート",
                "送信",
                "受信",
                "保存",
                "自分 / 終了",
            ];
            for t in heads.into_iter().filter(|t| show_proc || *t != "プロセス") {
                h.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let f = rows[row.index()];
                row.set_selected(selected == Some(f.remote_addr.as_str()));
                row.col(|ui| {
                    ui.label(&f.time);
                });
                if show_proc {
                    row.col(|ui| {
                        ui.label(f.process.as_deref().unwrap_or(""));
                    });
                }
                row.col(|ui| {
                    ui.label(if f.outbound { "→" } else { "←" })
                        .on_hover_text(if f.outbound {
                            "このマシンから始めた"
                        } else {
                            "相手から来た"
                        });
                });
                row.col(|ui| {
                    let tone = match f.protocol_no {
                        1 | 58 => theme::Tone::Icmp,
                        6 => theme::Tone::File,
                        17 => theme::Tone::Net,
                        _ => theme::Tone::Plain,
                    };
                    theme::badge(ui, f.protocol.as_str(), tone);
                });
                row.col(|ui| {
                    let name = f.name().unwrap_or("");
                    let mut tip = String::new();
                    if let Some(s) = &f.server_name {
                        tip += &format!("SNI / Host: {s}\n");
                    }
                    if let Some(n) = &f.dns_name {
                        tip += &format!("DNS: {n}\n");
                    }
                    if tip.is_empty() {
                        tip = "名前が分からない相手".into();
                    }
                    ui.label(RichText::new(name).monospace())
                        .on_hover_text(tip.trim_end());
                });
                row.col(|ui| {
                    let mut t = RichText::new(f.remote()).monospace();
                    if f.loopback {
                        t = t.color(weak);
                    }
                    let r = ui.label(t);
                    if !xtrace_pcap::has_ports(f.protocol_no) {
                        r.on_hover_text(format!(
                            "{} にはポートが無いので、アドレスだけで記録する\n\
                             (ping などの ICMP は WFP では System になるので、送信を処理していたスレッドのアプリにしている。\n\
                             相手から来た echo request に Windows が返事をする分などは System のまま)",
                            f.protocol
                        ));
                    }
                });
                for b in [f.bytes_out, f.bytes_in] {
                    row.col(|ui| {
                        ui.label(b.map_or_else(|| "—".into(), data::bytes))
                            .on_hover_text(if b.is_some() {
                                "通信全体のバイト数"
                            } else {
                                "まだ終わっていない (または終わりを記録できなかった)"
                            });
                    });
                }
                row.col(|ui| {
                    ui.label(data::bytes(f.captured));
                });
                row.col(|ui| {
                    let mut s = f.local.clone();
                    if let Some(e) = &f.ended {
                        s += &format!("  終了 {e}");
                    }
                    if f.icmp_errors.is_empty() {
                        ui.label(&s).on_hover_text(&s);
                    } else {
                        s += &format!("  ⚠ ICMP {}", f.icmp_errors.join(", "));
                        ui.label(RichText::new(&s).color(ui.visuals().warn_fg_color))
                            .on_hover_text(format!(
                                "{s}\n\nこの通信のパケットに対して返ってきた ICMP のエラー \
                                 (届かない・TTL 切れなど。中に入っている元のパケットから紐付けた)"
                            ));
                    }
                });
                if row.response().clicked() {
                    picked = Some(f.remote_addr.clone());
                }
            });
        });
    picked
}

/// 操作の種類ごとの件数を横棒で
fn op_bars(ui: &mut Ui, detail: Option<&Detail>) {
    let Some(d) = detail else { return };
    if d.file_counts.is_empty() && d.reg_counts.is_empty() {
        ui.label(RichText::new("表示期間内にファイル・レジストリの操作はありません").weak());
        return;
    }
    let col = diagram::Colors::from(ui);
    ui.horizontal_top(|ui| {
        for (title, counts, color) in [
            ("ファイル操作", &d.file_counts, col.file),
            ("レジストリ操作", &d.reg_counts, col.reg),
        ] {
            if counts.is_empty() {
                continue;
            }
            ui.vertical(|ui| {
                ui.label(RichText::new(title).strong());
                let max = counts.iter().map(|c| c.1).max().unwrap_or(1).max(1) as f32;
                for (op, n) in counts.iter().take(8) {
                    ui.horizontal(|ui| {
                        ui.add_sized([90.0, 16.0], egui::Label::new(RichText::new(op).small()));
                        let w = 160.0 * (*n as f32 / max);
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(160.0, 12.0), egui::Sense::hover());
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(rect.min, egui::vec2(w.max(1.0), 12.0)),
                            2.0,
                            color,
                        );
                        ui.label(RichText::new(n.to_string()).small());
                    });
                }
            });
            ui.add_space(24.0);
        }
    });
    ui.separator();
}

/// ファイル / キーごとの一覧。ファイルの行をクリックしたら、その NT パスを返す (中身の履歴を開く)
fn targets_table(ui: &mut Ui, what: &str, rows: &[&Target]) -> Option<String> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    if rows.is_empty() {
        ui.label(RichText::new("ありません").weak());
        return None;
    }
    let danger = ui.visuals().error_fg_color;
    // ファイルは hash.db の SHA-256 も出す (キーには無い)
    let hashes = rows.iter().any(|t| t.key.is_some());
    if hashes {
        // 文字を選べるラベルはクリックを取ってしまうので、行のクリックに回す
        ui.style_mut().interaction.selectable_labels = false;
    }
    let mut picked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(if hashes {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        })
        .column(Column::remainder().at_least(300.0).clip(true))
        .column(Column::auto().at_least(50.0))
        .column(Column::initial(180.0).clip(true))
        .column(Column::exact(180.0))
        .column(Column::exact(180.0))
        .columns(Column::initial(200.0).clip(true), usize::from(hashes))
        .header(theme::HEAD_H, |mut h| {
            let heads = [
                what,
                "回数",
                "操作",
                "最初",
                "最後",
                "SHA-256 (最後の操作の後)",
            ];
            for t in &heads[..5 + usize::from(hashes)] {
                h.col(|ui| {
                    ui.label(theme::bold(*t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let t = &rows[row.index()];
                row.col(|ui| {
                    let mut text = RichText::new(&t.name).monospace();
                    if t.failed > 0 {
                        text = text.color(danger);
                    }
                    ui.label(text).on_hover_text(if t.failed > 0 {
                        format!("{}\n失敗 {} 回", t.name, t.failed)
                    } else {
                        t.name.clone()
                    });
                });
                row.col(|ui| {
                    ui.label(t.count.to_string());
                });
                row.col(|ui| {
                    ui.label(&t.ops);
                });
                row.col(|ui| {
                    ui.label(&t.first);
                });
                row.col(|ui| {
                    ui.label(&t.last);
                });
                if hashes {
                    row.col(|ui| hash_cell(ui, t.hash.as_ref()));
                }
                if row.response().clicked() {
                    picked = t.key.as_ref().map(|k| k.0.clone());
                }
            });
        });
    picked
}

/// 時系列の一覧。ファイルの行をクリックしたら、その NT パスを返す (中身の履歴を開く)
fn ops_table(ui: &mut Ui, what: &str, rows: &[&Op]) -> Option<String> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    if rows.is_empty() {
        ui.label(RichText::new("ありません").weak());
        return None;
    }
    let danger = ui.visuals().error_fg_color;
    let hashes = rows.iter().any(|o| o.key.is_some());
    if hashes {
        ui.style_mut().interaction.selectable_labels = false;
    }
    let mut picked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(if hashes {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        })
        .column(Column::exact(180.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::initial(520.0).clip(true))
        .column(Column::remainder().clip(true))
        .columns(Column::initial(200.0).clip(true), usize::from(hashes))
        .header(theme::HEAD_H, |mut h| {
            let heads = ["時刻", "操作", what, "詳細", "SHA-256 (操作の後)"];
            for t in &heads[..4 + usize::from(hashes)] {
                h.col(|ui| {
                    ui.label(theme::bold(*t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let o = &rows[row.index()];
                let color: Option<Color32> = o.failed.then_some(danger);
                row.col(|ui| {
                    ui.label(&o.time);
                });
                row.col(|ui| {
                    let t = RichText::new(&o.op);
                    ui.label(if let Some(c) = color { t.color(c) } else { t });
                });
                row.col(|ui| {
                    ui.label(RichText::new(&o.target).monospace())
                        .on_hover_text(&o.target);
                });
                row.col(|ui| {
                    ui.label(&o.detail).on_hover_text(&o.detail);
                });
                if hashes {
                    row.col(|ui| hash_cell(ui, o.hash.as_ref()));
                }
                if row.response().clicked() {
                    picked = o.key.as_ref().map(|k| k.0.clone());
                }
            });
        });
    picked
}

/// 横断検索の結果。行をクリックしたらその行を返す
fn hits_table(ui: &mut Ui, rows: &[&search::Hit]) -> Option<search::Hit> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    // 文字を選べるラベルはクリックを取ってしまうので、行のクリックに回す
    ui.style_mut().interaction.selectable_labels = false;
    if rows.is_empty() {
        ui.label(RichText::new("見つかりませんでした").weak());
        return None;
    }
    let danger = ui.visuals().error_fg_color;
    let mut picked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .column(Column::exact(64.0))
        .column(Column::initial(160.0).clip(true))
        .column(Column::initial(400.0).clip(true))
        .column(Column::initial(220.0).clip(true))
        .column(Column::auto().at_least(40.0))
        .column(Column::remainder().at_least(170.0))
        .header(theme::HEAD_H, |mut h| {
            for t in ["種類", "プロセス", "対象", "内容", "回数", "最初"] {
                h.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let h = rows[row.index()];
                row.col(|ui| {
                    ui.label(h.kind.label());
                });
                row.col(|ui| {
                    let t = RichText::new(&h.process);
                    ui.label(if h.proc_.is_some() { t } else { t.weak() })
                        .on_hover_text(if h.proc_.is_some() {
                            "クリックでプロセスの詳細へ"
                        } else {
                            "表示中の一覧に無いプロセス"
                        });
                });
                row.col(|ui| {
                    let t = RichText::new(&h.target).monospace();
                    ui.label(if h.failed { t.color(danger) } else { t })
                        .on_hover_text(&h.target);
                });
                row.col(|ui| {
                    ui.label(&h.what).on_hover_text(&h.what);
                });
                row.col(|ui| {
                    ui.label(h.count.to_string());
                });
                row.col(|ui| {
                    ui.label(&h.first)
                        .on_hover_text(format!("最初 {}\n最後 {}", h.first, h.last));
                });
                if row.response().clicked() {
                    picked = Some(h.clone());
                }
            });
        });
    picked
}

impl App {
    /// ファイルの中身の履歴の窓を開く (同じ DB から 1 ファイル分を読むだけなので、その場で読む)
    fn open_hash_history(&mut self, nt_path: &str) {
        let Some(snap) = &self.snap else { return };
        self.hash_hist = Some(data::load_hash_history(&snap.dir, nt_path));
    }

    fn hash_history_window(&mut self, ctx: &egui::Context) {
        let Some(h) = self.hash_hist.clone() else {
            return;
        };
        let mut open = true;
        let mut follow = None;
        egui::Window::new("ファイルの中身の履歴")
            .open(&mut open)
            .default_size([1000.0, 420.0])
            .min_width(900.0)
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label(theme::bold(&h.path, 14.0)).on_hover_text(&h.nt_path);
                if let Some(e) = &h.error {
                    ui.label(RichText::new(e).color(ui.visuals().warn_fg_color));
                    return;
                }
                let changes = h.rows.iter().filter(|r| r.to.is_none()).count();
                ui.label(
                    RichText::new(format!(
                        "記録 {changes} 件 (中身・サイズが変わった時、名前の変更・削除の時に記録する。同じ中身で書き直しただけなら記録しない)"
                    ))
                    .weak(),
                );
                ui.add_space(6.0);
                if h.rows.is_empty() {
                    ui.label(
                        RichText::new("記録がありません (対象外の場所か、スキャンがまだ届いていない)").weak(),
                    );
                    return;
                }
                follow = hash_history_table(ui, &h.rows);
            });
        if !open {
            self.hash_hist = None;
        } else if let Some(p) = follow {
            self.open_hash_history(&p);
        }
    }
}

/// 中身の履歴の表。名前の変更の元・先の行をクリックしたら、そのパスを返す
fn hash_history_table(ui: &mut Ui, rows: &[data::HashHistoryRow]) -> Option<String> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    ui.style_mut().interaction.selectable_labels = false;
    let p = theme::pal(ui);
    let mut picked = None;
    let mut prev: Option<&str> = None;
    // 中身が前の記録から変わった行に印を付ける
    let changed: Vec<bool> = rows
        .iter()
        .map(|r| {
            let sha = r.hash.sha256.as_deref();
            let c = r.to.is_none()
                && !r.hash.gone
                && sha.is_some()
                && prev.is_some_and(|p| Some(p) != sha);
            if r.to.is_none() && sha.is_some() {
                prev = sha;
            }
            c
        })
        .collect();
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .column(Column::exact(180.0))
        .column(Column::initial(130.0).clip(true))
        .column(Column::initial(300.0).clip(true))
        .column(Column::auto().at_least(70.0))
        .column(Column::auto().at_least(60.0))
        .column(Column::remainder().clip(true))
        .header(theme::HEAD_H, |mut hd| {
            for t in [
                "記録した時刻",
                "種類",
                "SHA-256",
                "サイズ",
                "PID",
                "名前の変更",
            ] {
                hd.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(p.weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let i = row.index();
                let r = &rows[i];
                row.col(|ui| {
                    ui.label(&r.hash.time);
                });
                row.col(|ui| {
                    let kind = if r.to.is_some() {
                        format!("{} (ここから)", r.hash.kind)
                    } else {
                        r.hash.kind.to_owned()
                    };
                    let t = RichText::new(kind);
                    ui.label(if r.hash.gone {
                        t.color(p.danger_fg)
                    } else if changed[i] {
                        theme::bold(r.hash.kind, 12.5).color(p.accent)
                    } else {
                        t
                    });
                });
                row.col(|ui| {
                    let t = RichText::new(r.hash.text()).monospace();
                    ui.label(if changed[i] { t.color(p.accent) } else { t })
                        .on_hover_text(if changed[i] {
                            format!("{}\n前の記録から中身が変わった", r.hash.describe())
                        } else {
                            r.hash.describe()
                        });
                });
                row.col(|ui| {
                    ui.label(r.hash.size.map(data::bytes).unwrap_or_default());
                });
                row.col(|ui| {
                    ui.label(r.hash.pid.map(|p| p.to_string()).unwrap_or_default());
                });
                row.col(|ui| {
                    let text = match (&r.from, &r.to) {
                        (_, Some(to)) => format!("→ {to}"),
                        (Some(from), None) => format!("← {from}"),
                        _ => String::new(),
                    };
                    if !text.is_empty() {
                        ui.label(RichText::new(&text).monospace())
                            .on_hover_text(format!("{text}\nクリックでそのパスの履歴へ"));
                    }
                });
                if row.response().clicked() && (r.from.is_some() || r.to.is_some()) {
                    picked = r.other_nt.clone();
                }
            });
        });
    picked
}

/// hash.db の SHA-256 の欄 (記録が無ければ「-」)
fn hash_cell(ui: &mut Ui, h: Option<&data::FileHash>) {
    match h {
        Some(h) => {
            let t = RichText::new(h.text()).monospace();
            let t = if h.sha256.is_some() && !h.gone {
                t.weak()
            } else {
                t.color(ui.visuals().warn_fg_color)
            };
            ui.label(t).on_hover_text(h.describe());
        }
        None => {
            ui.label(RichText::new("-").weak())
                .on_hover_text("hash.db に記録がありません (対象外の場所か、計算する前)");
        }
    }
}

/// 読み込んだイメージとディスク上のファイルの記録 (hash.db) が合うか
fn disk_cell(ui: &mut Ui, m: &data::Module) {
    let p = theme::pal(ui);
    let Some(h) = &m.disk else {
        ui.label(RichText::new("記録なし").weak())
            .on_hover_text("hash.db にこのファイルの記録がありません");
        return;
    };
    let (text, color, why) = match (&m.sha256, &h.sha256) {
        (Some(a), Some(b)) if a == b => ("一致", p.ok, "読み込んだ中身とディスク上の記録が同じ"),
        (Some(_), Some(_)) => (
            "違う",
            p.danger_fg,
            "読み込んだ中身とディスク上の記録が違う (読み込みの前後に書き換えられた)",
        ),
        _ => ("比べられない", p.weak, "どちらかのハッシュがありません"),
    };
    ui.label(theme::bold(text, 12.5).color(color))
        .on_hover_text(format!("{why}\n\nディスク上の記録: {}", h.describe()));
}

/// 読み込んだイメージの一覧 (最初の読み込みの順)
fn modules_table(ui: &mut Ui, rows: &[&data::Module]) {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    if rows.is_empty() {
        ui.label(RichText::new("表示期間内に読み込んだ DLL の記録はありません").weak());
        return;
    }
    let warn = ui.visuals().warn_fg_color;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(180.0))
        .column(Column::initial(520.0).clip(true))
        .column(Column::initial(220.0).clip(true))
        .column(Column::auto().at_least(40.0))
        .column(Column::auto().at_least(90.0))
        .column(Column::remainder().clip(true))
        .header(theme::HEAD_H, |mut h| {
            for t in [
                "最初の読み込み",
                "イメージ",
                "署名者",
                "回数",
                "ディスクの記録",
                "SHA-256",
            ] {
                h.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, rows.len(), |mut row| {
                let m = rows[row.index()];
                row.col(|ui| {
                    ui.label(&m.first);
                });
                row.col(|ui| {
                    let mut t = m.path.clone();
                    if m.kernel {
                        t = format!("(カーネル) {t}");
                    }
                    ui.label(RichText::new(&t).monospace()).on_hover_text(&t);
                });
                row.col(|ui| {
                    let t = RichText::new(&m.signer);
                    ui.label(if m.sign_warn { t.color(warn) } else { t })
                        .on_hover_text(format!(
                            "{}\nOS の読み込み時の署名レベル: {}",
                            m.signer, m.signature
                        ));
                });
                row.col(|ui| {
                    ui.label(m.count.to_string());
                });
                row.col(|ui| disk_cell(ui, m));
                row.col(|ui| {
                    let sha = m.sha256.as_deref().unwrap_or("-");
                    ui.label(RichText::new(sha).monospace().weak())
                        .on_hover_text(sha);
                });
            });
        });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::K)) {
            self.palette.open = !self.palette.open;
            self.palette.focus = true;
            self.palette.cursor = 0;
        }
        let bar = |m| theme::bar_frame(&ctx, m);
        egui::Panel::top("top")
            .frame(bar(egui::Margin::symmetric(14, 8)))
            .show(ui, |ui| self.top_bar(ui));
        if let Some(msg) = self.rdap_banner() {
            let p = theme::pal_ctx(&ctx);
            egui::Panel::top("rdap-banner")
                .frame(
                    egui::Frame::new()
                        .fill(p.warn_bg)
                        .inner_margin(egui::Margin::symmetric(14, 6)),
                )
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(theme::bold("⚠ RDAP", 13.5).color(p.warn_fg));
                        ui.label(RichText::new(msg).color(p.warn_fg));
                    });
                });
        }
        egui::Panel::bottom("status")
            .frame(bar(egui::Margin::symmetric(14, 4)))
            .show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("rail")
            .frame(bar(egui::Margin::symmetric(9, 10)))
            .resizable(false)
            .exact_size(56.0)
            .show(ui, |ui| self.rail(ui));
        egui::Panel::left("tree")
            .frame(bar(egui::Margin::symmetric(12, 10)))
            .resizable(true)
            .default_size(400.0)
            .min_size(300.0)
            .show(ui, |ui| {
                if self.view == View::Images {
                    self.image_list(ui);
                } else {
                    self.tree(ui);
                }
            });
        egui::CentralPanel::default()
            .frame(theme::central_frame(&ctx))
            .show(ui, |ui| self.central(ui));
        if self.palette.open {
            self.command_palette(&ctx);
        }
        self.hash_history_window(&ctx);
    }
}

impl App {
    /// RDAP の上限・停止を知らせる文 (サービスとビューアで共有するファイルから)
    fn rdap_banner(&self) -> Option<String> {
        let Some((_, Ok(s))) = &self.rdap_status else {
            return None;
        };
        if let Some((until, status)) = s.pause {
            return Some(format!(
                "RDAP サーバーから HTTP {status} が返ったため (問い合わせが多すぎるか、止められた)、{} まで\
                 このマシンからの RDAP の問い合わせを止めています (サービス・ビューアとも)",
                local_time_ms(until)
            ));
        }
        if let Some(u) = s.limited_until {
            return Some(format!(
                "このマシンから RDAP への問い合わせが 24 時間の上限 ({} 回) に達しました。{} まで\
                 通信相手の持ち主を調べません (サービス・ビューアとも)",
                xtrace_rdap::DAILY_MAX,
                local_time_ms(u)
            ));
        }
        s.viewer_limited_until.map(|u| {
            format!(
                "ビューアからの RDAP の問い合わせが 24 時間の上限 ({} 回) に達しました。{} まで\
                 ビューアからは調べられません (サービスは続けます)",
                xtrace_rdap::VIEWER_DAILY_MAX,
                local_time_ms(u)
            )
        })
    }
}

/// RDAP を問い合わせなかった理由
fn skip_text(e: &xtrace_rdap::Skip) -> String {
    use xtrace_rdap::Skip;
    match e {
        Skip::NotGlobal => "RDAP に登録されていないアドレス".into(),
        Skip::Paused { until, status } => format!(
            "RDAP サーバーから HTTP {status} が返ったため、{} まで止めています",
            local_time_ms(*until)
        ),
        Skip::DailyLimit {
            until, max, viewer, ..
        } => format!(
            "{} 24 時間の上限 ({max} 回) に達しました。{} に 1 回分空きます",
            if *viewer {
                "ビューアからの"
            } else {
                "このマシンの (サービスとビューアの合計)"
            },
            local_time_ms(*until)
        ),
        Skip::NoServer(e) => format!("問い合わせ先が分かりません: {e}"),
        Skip::Usage(e) => format!(
            "回数を記録するファイルに書けないので問い合わせません (管理者として実行してください): {e}"
        ),
    }
}

/// UNIX 時刻 (ミリ秒) をローカル時刻 `MM-DD HH:MM` にする
fn local_time_ms(ms: u64) -> String {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        Storage::FileSystem::FileTimeToLocalFileTime,
        System::Time::FileTimeToSystemTime,
    };
    let ft = 116_444_736_000_000_000u64 + ms * 10_000;
    let utc = FILETIME {
        dwLowDateTime: ft as u32,
        dwHighDateTime: (ft >> 32) as u32,
    };
    let mut local: FILETIME = unsafe { std::mem::zeroed() };
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) } == 0
        || unsafe { FileTimeToSystemTime(&local, &mut st) } == 0
    {
        return ms.to_string();
    }
    format!(
        "{:02}-{:02} {:02}:{:02}",
        st.wMonth, st.wDay, st.wHour, st.wMinute
    )
}

/// 秒を「3.0 秒」「12 分」「2.5 時間」の (数字, 単位) に
fn duration_text(secs: f64) -> (String, String) {
    if secs < 60.0 {
        (format!("{secs:.1}"), "秒".into())
    } else if secs < 3600.0 {
        (format!("{:.0}", secs / 60.0), "分".into())
    } else if secs < 86_400.0 {
        (format!("{:.1}", secs / 3600.0), "時間".into())
    } else {
        (format!("{:.1}", secs / 86_400.0), "日".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_process_list() {
        let p = |pid, start, image: &str, end, files, nets| {
            let mut p = data::Proc::new(pid, start, Some(image.into()), data::Origin::Logged);
            p.end = end;
            p.files = files;
            p.nets = nets;
            p
        };
        let procs = [
            p(30, 1, r"\Device\x\b.exe", Some(9), 5, 0),
            p(10, 2, r"\Device\x\A.exe", None, 1, 7),
            p(20, 3, r"\Device\x\c.exe", Some(5), 5, 2),
        ];
        let order = |key, desc| {
            let mut v = vec![0, 1, 2];
            sort_procs(&procs, &mut v, key, desc, false);
            v
        };
        assert_eq!(order(SortKey::Default, true), [0, 1, 2]);
        assert_eq!(
            order(SortKey::Name, false),
            [1, 0, 2],
            "大文字小文字を区別しない"
        );
        assert_eq!(order(SortKey::Pid, false), [1, 2, 0]);
        assert_eq!(order(SortKey::Pid, true), [0, 2, 1]);
        assert_eq!(order(SortKey::Start, true), [2, 1, 0]);
        assert_eq!(
            order(SortKey::End, false),
            [2, 0, 1],
            "終了の無いものは後ろ"
        );
        // 同じ数なら起動の順
        assert_eq!(order(SortKey::Ops, true), [0, 2, 1]);
        assert_eq!(order(SortKey::Nets, true), [1, 2, 0]);
    }
}
