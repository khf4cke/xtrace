//! xtrace-viewer: 保存した DB を読んで、プロセスの親子ツリーと
//! 各プロセスが操作したファイル・レジストリを図と一覧で見る。
//!
//! 使い方: `xtrace-viewer.exe [DB のフォルダ]` (既定は C:\ProgramData\xtrace)。
//! DB は読み取り専用で開くので、サービスが動いたままでも使える (読むには管理者権限が要る)。

#![windows_subsystem = "windows"]

mod data;
mod diagram;
mod graph;
mod search;
mod timeline;

use std::{
    collections::HashSet,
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
        Box::new(move |_cc| Ok(Box::new(App::new(dir)))),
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
        ui.horizontal(|ui| {
            ui.label("DB のフォルダ");
            let r = ui.add(egui::TextEdit::singleline(&mut self.dir).desired_width(260.0));
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut changed = enter;
            egui::ComboBox::from_id_salt("range")
                .selected_text(self.range.label())
                .show_ui(ui, |ui| {
                    for r in Range::ALL {
                        changed |= ui.selectable_value(&mut self.range, r, r.label()).changed();
                    }
                });
            if ui.button("読み直す").clicked() {
                changed = true;
            }
            if changed && self.loading.is_none() {
                self.reload(Some(ui.ctx()));
            }
            ui.separator();
            ui.label("検索");
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("名前・PID・コマンドライン")
                        .desired_width(220.0),
                )
                .changed()
            {
                self.rows_dirty = true;
            }
            if ui
                .checkbox(&mut self.subtree_counts, "子孫も含めて数える")
                .changed()
            {
                self.rows_dirty = true;
            }
            ui.separator();
            if self.loading.is_some() {
                ui.spinner();
                ui.label("読み込み中…");
            } else if let Some(s) = &self.snap {
                let logged = s.procs.iter().filter(|p| !p.context).count();
                ui.label(format!(
                    "プロセス {logged} 個 ({:.1} 秒)",
                    s.elapsed.as_secs_f32()
                ));
            }
        });
        if let Some(s) = &self.snap
            && !s.warnings.is_empty()
        {
            for w in &s.warnings {
                ui.colored_label(ui.visuals().warn_fg_color, format!("読めませんでした: {w}"));
            }
        }
    }

    fn tree(&mut self, ui: &mut Ui) {
        if self.rows_dirty {
            self.rebuild_rows();
        }
        let Some(snap) = self.snap.clone() else {
            return;
        };
        let running = snap.procs.iter().filter(|p| p.alive).count();
        ui.horizontal(|ui| {
            for (side, label) in [
                (Side::Tree, "ツリー".to_owned()),
                (Side::Running, format!("実行中 ({running})")),
                (Side::Ranking, "操作の多い順".to_owned()),
            ] {
                if ui.selectable_label(self.side == side, label).clicked() && self.side != side {
                    self.side = side;
                    self.rows_dirty = true;
                }
            }
        });
        ui.horizontal(|ui| {
            if self.side == Side::Tree {
                if ui.small_button("すべて開く").clicked() {
                    self.expanded = (0..snap.procs.len())
                        .filter(|&i| !snap.procs[i].children.is_empty())
                        .collect();
                    self.rows_dirty = true;
                }
                if ui.small_button("すべて閉じる").clicked() {
                    self.expanded.clear();
                    self.rows_dirty = true;
                }
            }
            let before = (self.sort_key, self.sort_desc);
            egui::ComboBox::from_id_salt("proc_sort")
                .selected_text(format!("並び: {}", self.sort_key.label()))
                .width(110.0)
                .show_ui(ui, |ui| {
                    for k in SortKey::ALL {
                        ui.selectable_value(&mut self.sort_key, k, k.label());
                    }
                });
            if self.sort_key != SortKey::Default {
                let arrow = if self.sort_desc {
                    "↓ 降順"
                } else {
                    "↑ 昇順"
                };
                if ui
                    .small_button(arrow)
                    .on_hover_text("昇順と降順を切り替える")
                    .clicked()
                {
                    self.sort_desc = !self.sort_desc;
                }
            }
            if (self.sort_key, self.sort_desc) != before {
                self.rows_dirty = true;
                self.scroll_to_selected = true;
            }
            ui.label(RichText::new(format!("{} 行", self.rows.len())).weak());
        });
        if self.side == Side::Running {
            ui.label(
                RichText::new(format!("実行中 = {}", snap.alive_basis))
                    .small()
                    .weak(),
            );
        }
        ui.separator();
        let row_h = ui.spacing().interact_size.y;
        let mut area = egui::ScrollArea::vertical().auto_shrink(false);
        if self.scroll_to_selected {
            if self.rows_dirty {
                self.rebuild_rows();
            }
            if let Some(pos) = self
                .selected
                .and_then(|s| self.rows.iter().position(|&(i, _)| i == s))
            {
                let spacing = ui.spacing().item_spacing.y;
                let y = pos as f32 * (row_h + spacing);
                area = area.vertical_scroll_offset((y - 200.0).max(0.0));
            }
            self.scroll_to_selected = false;
        }
        let mut toggle = None;
        let mut pick = None;
        let rows = &self.rows;
        // 検索中・操作の多い順は平らな一覧、実行中は全部開いた木なので開閉しない
        let flat = self.side != Side::Tree || !self.search.trim().is_empty();
        let weak = ui.visuals().weak_text_color();
        area.show_rows(ui, row_h, rows.len(), |ui, range| {
            for &(i, depth) in &rows[range] {
                let p = &snap.procs[i];
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 14.0);
                    if flat || p.children.is_empty() {
                        ui.add_space(18.0);
                    } else {
                        let open = self.expanded.contains(&i);
                        if ui
                            .add(
                                egui::Button::new(if open { "▼" } else { "▶" })
                                    .frame(false)
                                    .small(),
                            )
                            .clicked()
                        {
                            toggle = Some(i);
                        }
                    }
                    let (f, r) = if self.subtree_counts {
                        (p.subtree_files, p.subtree_regs)
                    } else {
                        (p.files, p.regs)
                    };
                    let mut text = RichText::new(p.label());
                    if !p.alive {
                        text = text.color(weak);
                    }
                    if p.elevated {
                        text = text.strong();
                    }
                    let resp = ui.selectable_label(self.selected == Some(i), text);
                    if resp.clicked() {
                        pick = Some(i);
                    }
                    resp.on_hover_text(format!(
                        "{}\n開始 {}{}",
                        p.image,
                        p.start_text,
                        match &p.end_text {
                            Some(e) => format!("\n終了 {e}"),
                            None if p.alive => "\n実行中".to_owned(),
                            None => "\n終了の記録なし".to_owned(),
                        }
                    ));
                    if f + r > 0 {
                        ui.label(RichText::new(format!("F{f} R{r}")).small().weak());
                    }
                    // 通信 (このプロセスだけの数)
                    if p.nets > 0 {
                        ui.label(RichText::new(format!("N{}", p.nets)).small().weak())
                            .on_hover_text(format!("通信 {} 件", p.nets));
                    }
                });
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
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.view, View::Detail, "プロセスの詳細");
            ui.selectable_value(&mut self.view, View::Graph, "親子関係の全体図");
            ui.selectable_value(&mut self.view, View::Timeline, "時間軸");
            ui.selectable_value(&mut self.view, View::Search, "横断検索");
        });
        ui.separator();
        match self.view {
            View::Detail => self.details(ui),
            View::Graph => self.graph_view(ui),
            View::Timeline => self.timeline_view(ui),
            View::Search => self.search_view(ui),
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
        // 見出し
        ui.horizontal_wrapped(|ui| {
            ui.heading(p.label());
            if p.elevated {
                ui.colored_label(ui.visuals().warn_fg_color, "管理者");
            }
            if let Some(il) = p.integrity {
                ui.label(RichText::new(il).weak());
            }
            if let Some(u) = &p.user {
                ui.label(RichText::new(u).weak());
            }
        });
        ui.label(RichText::new(&p.image).monospace());
        if let Some(c) = &p.cmdline {
            ui.label(RichText::new(diagram::clip(c, 400)).monospace().weak());
        }
        let mut times = format!("開始 {}", p.start_text);
        if let Some(e) = &p.end_text {
            times.push_str(&format!("  終了 {e}"));
            if let Some(s) = p.exit_status {
                times.push_str(&format!("  (終了コード 0x{:X})", s as i32 as u32));
            }
        }
        match p.origin {
            data::Origin::Earlier => times.push_str("  (サービスより前から動いていた)"),
            data::Origin::Unknown => times.push_str("  (開始時刻不明)"),
            data::Origin::Logged => {}
        }
        if p.context {
            times.push_str("  (表示期間より前に起動)");
        }
        ui.label(times);
        if let Some(pp) = p.parent
            && ui.link(format!("親: {}", snap.procs[pp].label())).clicked()
        {
            self.select(pp, ui.ctx());
        }
        ui.separator();

        let detail = self
            .detail
            .as_ref()
            .filter(|(i, _)| *i == sel)
            .map(|(_, d)| d.clone());
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Diagram, "関係図");
            ui.selectable_value(&mut self.tab, Tab::Targets, "操作の対象");
            ui.selectable_value(
                &mut self.tab,
                Tab::Files,
                format!(
                    "ファイル ({})",
                    detail.as_ref().map_or(0, |d| d.files.len())
                ),
            );
            ui.selectable_value(
                &mut self.tab,
                Tab::Registry,
                format!(
                    "レジストリ ({})",
                    detail.as_ref().map_or(0, |d| d.regs.len())
                ),
            );
            ui.selectable_value(
                &mut self.tab,
                Tab::Modules,
                format!("DLL ({})", detail.as_ref().map_or(0, |d| d.modules.len())),
            );
            ui.selectable_value(
                &mut self.tab,
                Tab::Network,
                format!("通信 ({})", detail.as_ref().map_or(0, |d| d.flows.len())),
            );
            if matches!(self.tab, Tab::Files | Tab::Registry | Tab::Network) {
                ui.separator();
                ui.selectable_value(&mut self.list_mode, ListMode::Grouped, "対象ごと");
                ui.selectable_value(&mut self.list_mode, ListMode::Timeline, "時系列");
            }
            if matches!(
                self.tab,
                Tab::Files | Tab::Registry | Tab::Modules | Tab::Network
            ) {
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text(if self.tab == Tab::Network {
                            "名前・IP で絞り込み"
                        } else {
                            "パス・キーで絞り込み"
                        })
                        .desired_width(240.0),
                );
                if !self.filter.is_empty() && ui.small_button("×").clicked() {
                    self.filter.clear();
                }
            }
            if self.detail_rx.is_some() {
                ui.spinner();
            }
        });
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
                        Some((i, l)) if *i == sel => diagram::show(ui, &snap, l, scroll),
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
                    match self.list_mode {
                        ListMode::Grouped => {
                            let rows: Vec<&Target> =
                                targets.iter().filter(|t| keep(&t.name)).collect();
                            targets_table(ui, what, &rows);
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
                            );
                        }
                    }
                }
            }
        }
    }
}

impl App {
    /// 通信タブ: 相手ごと / 時系列の一覧と、Wireshark 用の書き出し
    fn network_tab(&mut self, ui: &mut Ui, p: &data::Proc, d: &Detail) {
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
                self.export_pcap(ui.ctx(), p, ids);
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
                hosts_table(ui, &hosts, max_h, selected.as_deref())
            }
            ListMode::Timeline => flows_table(ui, &flows, max_h, selected.as_deref()),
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

    fn export_pcap(&mut self, ctx: &egui::Context, p: &data::Proc, ids: Vec<i64>) {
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
        let stem = p
            .name
            .trim_end_matches(".exe")
            .replace(|c: char| !c.is_alphanumeric() && c != '-', "_");
        let out = downloads.join(format!("xtrace-{stem}-{}-{stamp}.pcapng", p.pid));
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
        .column(Column::remainder().at_least(170.0))
        .header(20.0, |mut h| {
            for t in [
                "相手 (名前)",
                "IP",
                "宛先",
                "回数",
                "送信",
                "受信",
                "保存",
                "最初",
            ] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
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

/// 通信を時系列で。行をクリックしたら相手の IP を返す
fn flows_table(
    ui: &mut Ui,
    rows: &[&data::NetFlow],
    max_h: f32,
    selected: Option<&str>,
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
        .column(Column::exact(36.0))
        .column(Column::exact(50.0))
        .column(Column::initial(220.0).clip(true))
        .column(Column::initial(180.0).clip(true))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::remainder().clip(true))
        .header(20.0, |mut h| {
            for t in [
                "開始",
                "向き",
                "",
                "相手 (名前)",
                "相手の IP:ポート",
                "送信",
                "受信",
                "保存",
                "自分 / 終了",
            ] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
                let f = rows[row.index()];
                row.set_selected(selected == Some(f.remote_addr.as_str()));
                row.col(|ui| {
                    ui.label(&f.time);
                });
                row.col(|ui| {
                    ui.label(if f.outbound { "→" } else { "←" })
                        .on_hover_text(if f.outbound {
                            "このマシンから始めた"
                        } else {
                            "相手から来た"
                        });
                });
                row.col(|ui| {
                    ui.label(&f.protocol);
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

fn targets_table(ui: &mut Ui, what: &str, rows: &[&Target]) {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    if rows.is_empty() {
        ui.label(RichText::new("ありません").weak());
        return;
    }
    let danger = ui.visuals().error_fg_color;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::remainder().at_least(300.0).clip(true))
        .column(Column::auto().at_least(50.0))
        .column(Column::initial(180.0).clip(true))
        .column(Column::exact(180.0))
        .column(Column::exact(180.0))
        .header(20.0, |mut h| {
            for t in [what, "回数", "操作", "最初", "最後"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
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
            });
        });
}

fn ops_table(ui: &mut Ui, what: &str, rows: &[&Op]) {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    if rows.is_empty() {
        ui.label(RichText::new("ありません").weak());
        return;
    }
    let danger = ui.visuals().error_fg_color;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(180.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::initial(520.0).clip(true))
        .column(Column::remainder().clip(true))
        .header(20.0, |mut h| {
            for t in ["時刻", "操作", what, "詳細"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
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
            });
        });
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
        .header(20.0, |mut h| {
            for t in ["種類", "プロセス", "対象", "内容", "回数", "最初"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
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
        .column(Column::remainder().clip(true))
        .header(20.0, |mut h| {
            for t in ["最初の読み込み", "イメージ", "署名者", "回数", "SHA-256"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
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
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            self.top_bar(ui);
            ui.add_space(2.0);
        });
        if let Some(msg) = self.rdap_banner() {
            egui::Panel::top("rdap-banner").show(ui, |ui| {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    let c = ui.visuals().warn_fg_color;
                    ui.label(RichText::new("⚠ RDAP").strong().color(c));
                    ui.label(RichText::new(msg).color(c));
                });
                ui.add_space(2.0);
            });
        }
        egui::Panel::left("tree")
            .resizable(true)
            .default_size(380.0)
            .min_size(300.0)
            .show(ui, |ui| self.tree(ui));
        egui::CentralPanel::default().show(ui, |ui| self.central(ui));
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
