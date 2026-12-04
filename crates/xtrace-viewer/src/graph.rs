//! 親子関係だけの全体図。表示中のすべてのプロセスを左から右への木で描き、拡大・縮小 (Ctrl+ホイール) と
//! ドラッグでの移動ができる。同じ親の下で、子を持たない同名のプロセスが 3 つ以上あれば 1 つの箱にまとめる。

use std::collections::HashMap;

use egui::{Align2, CornerRadius, FontId, Rect, Scene, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

use crate::data::Snapshot;
use crate::diagram::{Colors, clip};

const NODE_W: f32 = 190.0;
const NODE_H: f32 = 24.0;
const COL_GAP: f32 = 36.0;
const ROW_GAP: f32 = 6.0;
/// 木と木の間
const TREE_GAP: f32 = 18.0;
/// 同名の葉をまとめる数
const GROUP_MIN: usize = 3;

pub struct Node {
    /// 1 つ、またはまとめた同名のプロセス (開始順)
    pub procs: Vec<usize>,
    depth: usize,
    y: f32,
}

impl Node {
    fn rect(&self) -> Rect {
        Rect::from_min_size(
            pos2(self.depth as f32 * (NODE_W + COL_GAP), self.y),
            vec2(NODE_W, NODE_H),
        )
    }
}

pub struct Graph {
    pub nodes: Vec<Node>,
    edges: Vec<(usize, usize)>,
    pub bounds: Rect,
    /// プロセス → ノード
    pub node_of: HashMap<usize, usize>,
}

/// 子の一覧。`alive_only` のときは実行中のものだけで、親は一番近い実行中の先祖にする
pub fn forest(snap: &Snapshot, alive_only: bool) -> (Vec<usize>, Vec<Vec<usize>>) {
    let procs = &snap.procs;
    if !alive_only {
        return (
            snap.roots.clone(),
            procs.iter().map(|p| p.children.clone()).collect(),
        );
    }
    let mut children = vec![Vec::new(); procs.len()];
    let mut roots = Vec::new();
    for (i, p) in procs.iter().enumerate() {
        if !p.alive {
            continue;
        }
        let mut a = p.parent;
        while let Some(pi) = a {
            if procs[pi].alive {
                break;
            }
            a = procs[pi].parent;
        }
        match a {
            Some(pi) => children[pi].push(i),
            None => roots.push(i),
        }
    }
    let key = |&i: &usize| (procs[i].origin as u8, procs[i].start);
    roots.sort_by_key(key);
    for c in &mut children {
        c.sort_by_key(|&i| procs[i].start);
    }
    (roots, children)
}

pub fn build(snap: &Snapshot, alive_only: bool) -> Graph {
    let (roots, children) = forest(snap, alive_only);
    let mut g = Graph {
        nodes: Vec::new(),
        edges: Vec::new(),
        bounds: Rect::NOTHING,
        node_of: HashMap::new(),
    };
    let mut next_y = 0.0f32;
    for r in roots {
        place(snap, &children, &mut g, vec![r], 0, &mut next_y);
        next_y += TREE_GAP;
    }
    for n in &g.nodes {
        g.bounds = g.bounds.union(n.rect());
    }
    if g.nodes.is_empty() {
        g.bounds = Rect::from_min_size(pos2(0.0, 0.0), vec2(NODE_W, NODE_H));
    }
    g
}

/// ノードを置いて縦位置を返す。葉は上から順に、親は子の中央に置く
fn place(
    snap: &Snapshot,
    children: &[Vec<usize>],
    g: &mut Graph,
    procs: Vec<usize>,
    depth: usize,
    next_y: &mut f32,
) -> usize {
    let n = g.nodes.len();
    for &p in &procs {
        g.node_of.insert(p, n);
    }
    g.nodes.push(Node {
        procs: procs.clone(),
        depth,
        y: 0.0,
    });
    // まとめたノードは葉
    let kids = if procs.len() == 1 {
        &children[procs[0]]
    } else {
        &Vec::new()
    };
    if kids.is_empty() {
        g.nodes[n].y = *next_y;
        *next_y += NODE_H + ROW_GAP;
        return n;
    }
    // 子を持たない同名のものをまとめる (最初に現れた位置に置く)
    let mut items: Vec<Vec<usize>> = Vec::new();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    let leaf_counts = kids.iter().filter(|&&k| children[k].is_empty()).fold(
        HashMap::<&str, usize>::new(),
        |mut m, &k| {
            *m.entry(snap.procs[k].name.as_str()).or_default() += 1;
            m
        },
    );
    for &k in kids {
        let name = snap.procs[k].name.as_str();
        if children[k].is_empty() && leaf_counts[name] >= GROUP_MIN {
            match by_name.get(name) {
                Some(&at) => items[at].push(k),
                None => {
                    by_name.insert(name, items.len());
                    items.push(vec![k]);
                }
            }
        } else {
            items.push(vec![k]);
        }
    }
    let mut ys = Vec::new();
    for item in items {
        let c = place(snap, children, g, item, depth + 1, next_y);
        g.edges.push((n, c));
        ys.push(g.nodes[c].y);
    }
    let (lo, hi) = ys
        .iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), &y| (lo.min(y), hi.max(y)));
    g.nodes[n].y = (lo + hi) / 2.0;
    n
}

/// 見る範囲を、プロセス `i` を中心にした実寸の範囲にする
pub fn focus(g: &Graph, i: usize, view: Vec2Like) -> Option<Rect> {
    let n = g.node_of.get(&i)?;
    Some(Rect::from_center_size(
        g.nodes[*n].rect().center(),
        vec2(view.0, view.1),
    ))
}

/// 画面の大きさ (幅, 高さ)
pub type Vec2Like = (f32, f32);

/// 描いて、クリックされたプロセスを返す
pub fn show(
    ui: &mut Ui,
    snap: &Snapshot,
    g: &Graph,
    scene_rect: &mut Rect,
    selected: Option<usize>,
) -> Option<usize> {
    let col = Colors::from(ui);
    let outer_w = ui.available_width().max(1.0);
    let mut clicked = None;
    Scene::new()
        .zoom_range(0.02..=2.0)
        .show(ui, scene_rect, |ui| {
            let clip_r = ui.clip_rect();
            let zoom = outer_w / clip_r.width().max(1.0);
            let painter = ui.painter().clone();
            // 当たり判定は全体で 1 つ (ノードごとに作ると数千個になるため)
            let resp = ui.interact(g.bounds, ui.scope_id().with("graph_hit"), Sense::click());
            let pointer = resp.hover_pos();

            let stroke = Stroke::new(1.0 / zoom.max(0.5), col.edge);
            for &(a, b) in &g.edges {
                let (ra, rb) = (g.nodes[a].rect(), g.nodes[b].rect());
                let pa = ra.right_center();
                let pb = rb.left_center();
                let span = Rect::from_two_pos(pa, pb).expand(2.0);
                if !span.intersects(clip_r) {
                    continue;
                }
                let mx = pa.x + COL_GAP / 2.0;
                painter.line_segment([pa, pos2(mx, pa.y)], stroke);
                painter.line_segment([pos2(mx, pa.y), pos2(mx, pb.y)], stroke);
                painter.line_segment([pos2(mx, pb.y), pb], stroke);
            }

            let mut hovered = None;
            for n in &g.nodes {
                let rect = n.rect();
                if !rect.intersects(clip_r) {
                    continue;
                }
                let first = &snap.procs[n.procs[0]];
                let is_sel = selected.is_some_and(|s| n.procs.contains(&s));
                let alive = n.procs.iter().any(|&i| snap.procs[i].alive);
                let fill = if is_sel {
                    col.selected
                } else if alive {
                    col.node
                } else {
                    col.node_dim
                };
                // SYSTEM のプロセスも「昇格」になり全体が赤くなるので、全体図では管理者の印を付けない
                let border = Stroke::new(1.0, col.edge);
                painter.rect(
                    rect,
                    CornerRadius::same(4),
                    fill,
                    border,
                    StrokeKind::Inside,
                );
                if alive {
                    painter.circle_filled(rect.left_center() + vec2(7.0, 0.0), 3.0, col.alive);
                }
                // 縮小すると字が読めないので描かない
                if zoom >= 0.35 {
                    let text = if n.procs.len() > 1 {
                        format!("{}  ×{}", clip(&first.name, 20), n.procs.len())
                    } else {
                        format!("{}  ({})", clip(&first.name, 20), first.pid)
                    };
                    painter.text(
                        rect.left_center() + vec2(14.0, 0.0),
                        Align2::LEFT_CENTER,
                        text,
                        FontId::proportional(12.0),
                        if alive { col.text } else { col.weak },
                    );
                }
                if pointer.is_some_and(|p| rect.contains(p)) {
                    hovered = Some(n);
                }
            }
            if let Some(n) = hovered {
                let p = &snap.procs[n.procs[0]];
                let tip = if n.procs.len() > 1 {
                    let pids: Vec<String> = n
                        .procs
                        .iter()
                        .take(20)
                        .map(|&i| snap.procs[i].pid.to_string())
                        .collect();
                    format!(
                        "{} が {} 個 (子なし)\nPID {}{}\nクリックで最初のものを選ぶ",
                        p.name,
                        n.procs.len(),
                        pids.join(", "),
                        if n.procs.len() > 20 { " …" } else { "" }
                    )
                } else {
                    let mut t = format!("{}\nPID {}  開始 {}", p.image, p.pid, p.start_text);
                    if let Some(e) = &p.end_text {
                        t.push_str(&format!("\n終了 {e}"));
                    } else if p.alive {
                        t.push_str("\n実行中");
                    }
                    if let Some(c) = &p.cmdline {
                        t.push_str(&format!("\n{}", clip(c, 300)));
                    }
                    t
                };
                if resp.clicked() {
                    clicked = Some(n.procs[0]);
                }
                resp.on_hover_text(tip);
            }
        });
    clicked
}
