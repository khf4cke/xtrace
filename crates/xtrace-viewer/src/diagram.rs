//! 選んだプロセスを中心にした関係図。
//! 左から右へ「先祖 → 選んだプロセス → 子孫」の木を描き、選んだプロセスの右に
//! よく操作したファイル・レジストリキーを並べて線でつなぐ。

use egui::{
    Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2, pos2,
    vec2,
};

use crate::data::{Detail, Proc, Snapshot, Target};

const NODE_W: f32 = 210.0;
const NODE_H: f32 = 46.0;
const COL_GAP: f32 = 60.0;
const ROW_GAP: f32 = 12.0;
const TARGET_W: f32 = 340.0;
const TARGET_H: f32 = 30.0;
/// 子孫をこれ以上は描かない
pub const MAX_NODES: usize = 400;
const MAX_TARGETS: usize = 15;

struct Node {
    proc_: usize,
    depth: usize,
    y: f32,
}

pub struct Layout {
    nodes: Vec<Node>,
    edges: Vec<(usize, usize)>,
    /// 選んだプロセスのノード番号
    center: usize,
    /// 描ききれなかった子孫の数
    pub hidden: u64,
    size: Vec2,
}

/// 先祖の鎖 + 選んだプロセスの子孫 (幅優先で MAX_NODES まで) を並べる
pub fn layout(snap: &Snapshot, selected: usize) -> Layout {
    let procs = &snap.procs;
    let mut chain = vec![selected];
    while let Some(p) = procs[*chain.last().unwrap()].parent {
        chain.push(p);
        if chain.len() > 64 {
            break;
        }
    }
    chain.reverse();
    let base = chain.len() - 1;

    // 描く子孫を幅優先で選ぶ
    let mut include = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::from([selected]);
    include.insert(selected);
    while let Some(i) = queue.pop_front() {
        for &c in &procs[i].children {
            if include.len() >= MAX_NODES {
                break;
            }
            include.insert(c);
            queue.push_back(c);
        }
    }
    let hidden = procs[selected].subtree.saturating_sub(include.len() as u64);

    let mut nodes: Vec<Node> = Vec::new();
    let mut edges = Vec::new();
    // 先祖 (選んだプロセスの縦位置は後で決める)
    for (d, &p) in chain.iter().enumerate().take(base) {
        nodes.push(Node {
            proc_: p,
            depth: d,
            y: 0.0,
        });
        if d > 0 {
            edges.push((d - 1, d));
        }
    }
    // 子孫: 葉を上から順に置き、親は子の中央に置く (帰りがけ順、スタックで)
    let mut next_leaf = 0.0f32;
    let center = nodes.len();
    nodes.push(Node {
        proc_: selected,
        depth: base,
        y: 0.0,
    });
    if base > 0 {
        edges.push((base - 1, center));
    }
    // (ノード番号, 子を積んだか)
    let mut stack = vec![(center, false)];
    while let Some((n, expanded)) = stack.pop() {
        let p = nodes[n].proc_;
        let kids: Vec<usize> = procs[p]
            .children
            .iter()
            .copied()
            .filter(|c| include.contains(c))
            .collect();
        if kids.is_empty() {
            nodes[n].y = next_leaf;
            next_leaf += NODE_H + ROW_GAP;
            continue;
        }
        if !expanded {
            stack.push((n, true));
            let first = nodes.len();
            for &k in &kids {
                edges.push((n, nodes.len()));
                nodes.push(Node {
                    proc_: k,
                    depth: nodes[n].depth + 1,
                    y: 0.0,
                });
            }
            for i in (first..nodes.len()).rev() {
                stack.push((i, false));
            }
        } else {
            let ys: Vec<f32> = edges
                .iter()
                .filter(|(a, _)| *a == n)
                .map(|&(_, b)| nodes[b].y)
                .collect();
            let (lo, hi) = ys
                .iter()
                .fold((f32::MAX, f32::MIN), |(lo, hi), &y| (lo.min(y), hi.max(y)));
            nodes[n].y = (lo + hi) / 2.0;
        }
    }
    let cy = nodes[center].y;
    for n in nodes.iter_mut().take(base) {
        n.y = cy;
    }
    let depth = nodes.iter().map(|n| n.depth).max().unwrap_or(0) + 1;
    let height = next_leaf.max(NODE_H);
    Layout {
        nodes,
        edges,
        center,
        hidden,
        size: vec2(depth as f32 * (NODE_W + COL_GAP), height),
    }
}

pub struct Colors {
    pub node: Color32,
    pub node_dim: Color32,
    pub selected: Color32,
    pub text: Color32,
    pub weak: Color32,
    pub edge: Color32,
    pub file: Color32,
    pub reg: Color32,
    pub danger: Color32,
    pub alive: Color32,
}

impl Colors {
    pub fn from(ui: &Ui) -> Self {
        let v = ui.visuals();
        let dark = v.dark_mode;
        Self {
            node: v.widgets.inactive.bg_fill,
            node_dim: v.faint_bg_color,
            selected: v.selection.bg_fill,
            text: v.text_color(),
            weak: v.weak_text_color(),
            edge: v.weak_text_color(),
            file: if dark {
                Color32::from_rgb(70, 140, 210)
            } else {
                Color32::from_rgb(40, 110, 190)
            },
            reg: if dark {
                Color32::from_rgb(200, 150, 60)
            } else {
                Color32::from_rgb(170, 110, 20)
            },
            danger: if dark {
                Color32::from_rgb(230, 90, 90)
            } else {
                Color32::from_rgb(200, 40, 40)
            },
            alive: if dark {
                Color32::from_rgb(90, 190, 110)
            } else {
                Color32::from_rgb(40, 150, 70)
            },
        }
    }
}

/// 描画する。クリックされたプロセスを返す
/// `scroll` のときは選んだプロセスが見える位置までスクロールする (子が多いと図の下のほうになるため)
pub fn show(ui: &mut Ui, snap: &Snapshot, l: &Layout, scroll: bool) -> Option<usize> {
    let col = Colors::from(ui);
    let (resp, painter) = ui.allocate_painter(l.size + vec2(40.0, 40.0), Sense::click());
    let origin = resp.rect.min + vec2(20.0, 20.0);
    let pos = |n: &Node| origin + vec2(n.depth as f32 * (NODE_W + COL_GAP), n.y);

    // 線 (直角に曲げる)
    let stroke = Stroke::new(1.2, col.edge);
    for &(a, b) in &l.edges {
        let pa = pos(&l.nodes[a]) + vec2(NODE_W, NODE_H / 2.0);
        let pb = pos(&l.nodes[b]) + vec2(0.0, NODE_H / 2.0);
        let mx = pa.x + COL_GAP / 2.0;
        painter.line_segment([pa, pos2(mx, pa.y)], stroke);
        painter.line_segment([pos2(mx, pa.y), pos2(mx, pb.y)], stroke);
        painter.line_segment([pos2(mx, pb.y), pb], stroke);
    }

    let mut clicked = None;
    let pointer = resp.hover_pos();
    let mut hovered: Option<usize> = None;
    for (i, n) in l.nodes.iter().enumerate() {
        let p = &snap.procs[n.proc_];
        let rect = Rect::from_min_size(pos(n), vec2(NODE_W, NODE_H));
        let is_center = i == l.center;
        if is_center && scroll {
            ui.scroll_to_rect(rect.expand(80.0), Some(egui::Align::Center));
        }
        let fill = if is_center {
            col.selected
        } else if p.end.is_some() || p.context {
            col.node_dim
        } else {
            col.node
        };
        let border = if p.elevated {
            Stroke::new(1.5, col.danger)
        } else {
            Stroke::new(1.0, col.edge)
        };
        painter.rect(
            rect,
            CornerRadius::same(6),
            fill,
            border,
            StrokeKind::Inside,
        );
        let name = clip(&p.name, 24);
        painter.text(
            rect.min + vec2(8.0, 6.0),
            Align2::LEFT_TOP,
            format!("{name}  ({})", p.pid),
            FontId::proportional(13.0),
            col.text,
        );
        let mut sub = format!("ファイル {}  レジストリ {}", p.files, p.regs);
        if p.end.is_some() {
            sub.push_str("  終了");
        }
        painter.text(
            rect.min + vec2(8.0, 26.0),
            Align2::LEFT_TOP,
            sub,
            FontId::proportional(11.0),
            col.weak,
        );
        if pointer.is_some_and(|pt| rect.contains(pt)) {
            hovered = Some(n.proc_);
            if resp.clicked() {
                clicked = Some(n.proc_);
            }
        }
    }
    if l.hidden > 0 {
        let c = &l.nodes[l.center];
        painter.text(
            pos(c) + vec2(0.0, -6.0),
            Align2::LEFT_BOTTOM,
            format!("(子孫のうち {} 個は省略)", l.hidden),
            FontId::proportional(11.0),
            col.weak,
        );
    }

    if let Some(h) = hovered {
        let p = &snap.procs[h];
        let mut tip = format!("{}\nPID {}  開始 {}", p.image, p.pid, p.start_text);
        if let Some(e) = &p.end_text {
            tip.push_str(&format!("\n終了 {e}"));
        }
        if let Some(c) = &p.cmdline {
            tip.push_str(&format!("\n{}", clip(c, 300)));
        }
        resp.on_hover_text(tip);
    }
    clicked
}

/// 「操作の対象」の図: 左に選んだプロセス、右によく操作したファイル (上) とレジストリキー (下) を並べて線でつなぐ。
/// 線の太さは操作回数に比例。対象をクリックすると、その名前を返す (一覧で絞り込むため)
pub fn show_targets(ui: &mut Ui, p: &Proc, d: &Detail) -> Option<String> {
    let col = Colors::from(ui);
    let groups = [
        ("ファイル", &d.files, col.file),
        ("レジストリ", &d.regs, col.reg),
    ];
    let shown: Vec<(&str, Vec<&Target>, Color32, usize)> = groups
        .iter()
        .filter(|g| !g.1.is_empty())
        .map(|(title, list, color)| {
            (
                *title,
                list.iter().take(MAX_TARGETS).collect(),
                *color,
                list.len(),
            )
        })
        .collect();
    if shown.is_empty() {
        return None;
    }
    let row = TARGET_H + 6.0;
    let header = 22.0;
    let height: f32 = shown
        .iter()
        .map(|g| header + g.1.len() as f32 * row + 16.0)
        .sum();
    let width = NODE_W + 160.0 + TARGET_W + 140.0;
    let (resp, painter) =
        ui.allocate_painter(vec2(width, height) + vec2(40.0, 20.0), Sense::click());
    let origin = resp.rect.min + vec2(20.0, 10.0);
    let pointer = resp.hover_pos();

    // 左のプロセス (縦の中央)
    let node = Rect::from_min_size(
        origin + vec2(0.0, height / 2.0 - NODE_H / 2.0),
        vec2(NODE_W, NODE_H),
    );
    let from = node.right_center();
    let x = origin.x + NODE_W + 160.0;
    let max = shown
        .iter()
        .flat_map(|g| g.1.iter().map(|t| t.count))
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let mut y = origin.y;
    let mut clicked = None;
    for (title, list, color, total) in &shown {
        let more = if *total > list.len() {
            format!("  (多い順に {} / {total} 件)", list.len())
        } else {
            String::new()
        };
        painter.text(
            pos2(x, y + header / 2.0),
            Align2::LEFT_CENTER,
            format!("{title}{more}"),
            FontId::proportional(12.0),
            *color,
        );
        y += header;
        for t in list {
            let r = Rect::from_min_size(pos2(x, y), vec2(TARGET_W, TARGET_H));
            let w = 1.0 + 4.0 * (t.count as f32 / max).sqrt();
            curve(
                &painter,
                from,
                r.left_center(),
                Stroke::new(w, color.gamma_multiply(0.55)),
            );
            let fill = color.gamma_multiply(0.15);
            let border = if t.failed > 0 {
                Stroke::new(1.5, col.danger)
            } else {
                Stroke::new(1.0, *color)
            };
            painter.rect(r, CornerRadius::same(4), fill, border, StrokeKind::Inside);
            painter.text(
                r.left_center() + vec2(6.0, 0.0),
                Align2::LEFT_CENTER,
                clip_left(&t.name, 46),
                FontId::proportional(12.0),
                col.text,
            );
            painter.text(
                r.right_center() + vec2(8.0, 0.0),
                Align2::LEFT_CENTER,
                format!("×{}  {}", t.count, clip(&t.ops, 30)),
                FontId::proportional(11.0),
                col.weak,
            );
            if pointer.is_some_and(|pt| r.contains(pt)) {
                let mut tip = format!(
                    "{}\n{} 回: {}\n{} 〜 {}",
                    t.name, t.count, t.ops, t.first, t.last
                );
                if t.failed > 0 {
                    tip.push_str(&format!("\n失敗 {} 回", t.failed));
                }
                resp.clone().on_hover_text(tip);
                if resp.clicked() {
                    clicked = Some(t.name.clone());
                }
            }
            y += row;
        }
        y += 16.0;
    }
    painter.rect(
        node,
        CornerRadius::same(6),
        col.selected,
        Stroke::new(1.0, col.edge),
        StrokeKind::Inside,
    );
    painter.text(
        node.min + vec2(8.0, 6.0),
        Align2::LEFT_TOP,
        format!("{}  ({})", clip(&p.name, 24), p.pid),
        FontId::proportional(13.0),
        col.text,
    );
    painter.text(
        node.min + vec2(8.0, 26.0),
        Align2::LEFT_TOP,
        format!("ファイル {}  レジストリ {}", p.files, p.regs),
        FontId::proportional(11.0),
        col.weak,
    );
    clicked
}

/// a から b へ横向きの S 字カーブ
fn curve(painter: &egui::Painter, a: Pos2, b: Pos2, stroke: Stroke) {
    let dx = (b.x - a.x) * 0.5;
    let pts: Vec<Pos2> = (0..=24)
        .map(|i| {
            let t = i as f32 / 24.0;
            let u = 1.0 - t;
            let c1 = a + vec2(dx, 0.0);
            let c2 = b - vec2(dx, 0.0);
            pos2(
                u * u * u * a.x + 3.0 * u * u * t * c1.x + 3.0 * u * t * t * c2.x + t * t * t * b.x,
                u * u * u * a.y + 3.0 * u * u * t * c1.y + 3.0 * u * t * t * c2.y + t * t * t * b.y,
            )
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

pub fn clip(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        s.chars().take(n - 1).collect::<String>() + "…"
    } else {
        s.to_owned()
    }
}

/// パスは末尾 (ファイル名側) が大事なので左を削る
pub fn clip_left(s: &str, n: usize) -> String {
    let len = s.chars().count();
    if len > n {
        "…".to_owned() + &s.chars().skip(len - (n - 1)).collect::<String>()
    } else {
        s.to_owned()
    }
}
