//! 時間軸の図。上に全プロセスのファイル・レジストリ操作の数 (時間ごと)、その下に左の一覧のプロセスを
//! 起動から終了までの横棒で並べる。Ctrl+ホイールで拡大・縮小、ドラッグで左右に移動、ダブルクリックで元に戻す。

use egui::{
    Align2, Color32, CornerRadius, FontId, Rect, RichText, Sense, Stroke, StrokeKind, Ui, pos2,
    vec2,
};
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    Storage::FileSystem::FileTimeToLocalFileTime,
    System::Time::FileTimeToSystemTime,
};

use crate::data::{FILETIME_SEC, Histogram, Snapshot};
use crate::diagram::{Colors, clip};

const LABEL_W: f32 = 230.0;
const ROW_H: f32 = 18.0;
const AXIS_H: f32 = 22.0;
const HIST_H: f32 = 56.0;
/// 右端のスクロールバーの分は当たり判定から外す
const SCROLLBAR_W: f32 = 14.0;

/// 見ている時間の範囲 (FILETIME)
#[derive(Clone, Copy)]
pub struct Window {
    pub t0: f64,
    pub t1: f64,
}

impl Window {
    /// 表示期間の初め (全期間なら一番早い起動) から今まで
    pub fn full(snap: &Snapshot) -> Self {
        let from = if snap.from > 0 {
            snap.from
        } else {
            snap.procs
                .iter()
                .filter(|p| p.start > 0)
                .map(|p| p.start)
                .min()
                .unwrap_or(snap.now - 3600 * FILETIME_SEC)
        };
        Self {
            t0: from as f64,
            t1: snap.now as f64,
        }
    }

    fn span(&self) -> f64 {
        (self.t1 - self.t0).max(1.0)
    }
}

/// ローカル時刻との差 (100ns)。夏時間の切り替えは考えない
fn local_offset() -> i64 {
    let now = crate::data::filetime_now();
    let ft = to_ft(now);
    let mut local = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: 有効なポインタを渡すだけ
    if unsafe { FileTimeToLocalFileTime(&ft, &mut local) } == 0 {
        return 0;
    }
    from_ft(local) - now
}

fn to_ft(t: i64) -> FILETIME {
    FILETIME {
        dwLowDateTime: t as u32,
        dwHighDateTime: (t >> 32) as u32,
    }
}

fn from_ft(f: FILETIME) -> i64 {
    ((f.dwHighDateTime as i64) << 32) | f.dwLowDateTime as i64
}

/// ローカルの FILETIME → (月, 日, 時, 分, 秒)
fn parts(local: i64) -> (u16, u16, u16, u16, u16) {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: 有効なポインタを渡すだけ
    unsafe { FileTimeToSystemTime(&to_ft(local), &mut st) };
    (st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond)
}

/// 目盛りの間隔 (秒) を、ちょうど 6〜12 本くらいになるように選ぶ
fn tick_step(span_secs: f64) -> i64 {
    const STEPS: [i64; 16] = [
        1,
        2,
        5,
        10,
        15,
        30,
        60,
        120,
        300,
        600,
        900,
        1800,
        3600,
        3 * 3600,
        6 * 3600,
        12 * 3600,
    ];
    STEPS
        .iter()
        .copied()
        .find(|&s| span_secs / s as f64 <= 10.0)
        .unwrap_or(86_400 * ((span_secs / 86_400.0 / 10.0).ceil() as i64).max(1))
}

/// 描いて、クリックされたプロセスを返す。`rows` は左の一覧の (プロセス番号, 深さ)
pub fn show(
    ui: &mut Ui,
    snap: &Snapshot,
    rows: &[(usize, usize)],
    win: &mut Window,
    hist: Option<&Histogram>,
    selected: Option<usize>,
) -> Option<usize> {
    let col = Colors::from(ui);
    let offset = local_offset();
    ui.label(
        RichText::new(format!(
            "左の一覧に出ている {} 個のプロセスを、起動から終了までの棒で表示 (緑は実行中)。Ctrl+ホイールで拡大・縮小、ドラッグで移動、ダブルクリックで元に戻す",
            rows.len()
        ))
        .weak(),
    );

    // ---- 目盛りと操作数 ----
    let width = ui.available_width();
    let (head, _) = ui.allocate_exact_size(vec2(width, AXIS_H + HIST_H), Sense::hover());
    let plot_x0 = head.left() + LABEL_W;
    let plot_w = (head.right() - SCROLLBAR_W - plot_x0).max(10.0);
    let x_of = |t: f64| plot_x0 + ((t - win.t0) / win.span()) as f32 * plot_w;
    let painter = ui.painter_at(head);

    let span_secs = win.span() / FILETIME_SEC as f64;
    let step = tick_step(span_secs) * FILETIME_SEC;
    let mut t = ((win.t0 as i64 + offset) / step + 1) * step - offset;
    let show_date = span_secs > 86_400.0 || step >= 86_400 * FILETIME_SEC;
    while (t as f64) < win.t1 {
        let x = x_of(t as f64);
        let (mo, d, h, mi, s) = parts(t + offset);
        let text = if show_date && h == 0 && mi == 0 {
            format!("{mo}/{d}")
        } else if step < 60 * FILETIME_SEC {
            format!("{h:02}:{mi:02}:{s:02}")
        } else {
            format!("{h:02}:{mi:02}")
        };
        painter.line_segment(
            [pos2(x, head.top() + AXIS_H - 4.0), pos2(x, head.bottom())],
            Stroke::new(1.0, col.edge.gamma_multiply(0.4)),
        );
        painter.text(
            pos2(x, head.top() + 2.0),
            Align2::CENTER_TOP,
            text,
            FontId::proportional(11.0),
            col.weak,
        );
        t += step;
    }
    painter.text(
        pos2(head.left(), head.top() + AXIS_H + 4.0),
        Align2::LEFT_TOP,
        "操作の数 (全プロセス)",
        FontId::proportional(11.0),
        col.weak,
    );
    painter.text(
        pos2(head.left(), head.top() + AXIS_H + 20.0),
        Align2::LEFT_TOP,
        "■ ファイル",
        FontId::proportional(11.0),
        col.file,
    );
    painter.text(
        pos2(head.left() + 70.0, head.top() + AXIS_H + 20.0),
        Align2::LEFT_TOP,
        "■ レジストリ",
        FontId::proportional(11.0),
        col.reg,
    );
    match hist {
        Some(h) => draw_hist(&painter, h, win, plot_x0, plot_w, head, &col),
        None => {
            painter.text(
                pos2(plot_x0 + 4.0, head.top() + AXIS_H + HIST_H / 2.0),
                Align2::LEFT_CENTER,
                "読み込み中…",
                FontId::proportional(11.0),
                col.weak,
            );
        }
    }
    ui.separator();

    // ---- プロセスの棒 ----
    let mut visible: Vec<(Rect, usize)> = Vec::new();
    let body_top = ui.cursor().top();
    let out = egui::ScrollArea::vertical()
        .id_salt("timeline_rows")
        .auto_shrink(false)
        .show_rows(ui, ROW_H, rows.len(), |ui, range| {
            for &(i, depth) in &rows[range] {
                let (row, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), Sense::hover());
                visible.push((row, i));
                let p = &snap.procs[i];
                let painter = ui.painter();
                if selected == Some(i) {
                    painter.rect_filled(row, 0.0, col.selected.gamma_multiply(0.5));
                }
                painter.text(
                    pos2(
                        row.left() + 4.0 + depth.min(12) as f32 * 10.0,
                        row.center().y,
                    ),
                    Align2::LEFT_CENTER,
                    clip(&p.label(), 30),
                    FontId::proportional(12.0),
                    if p.alive { col.text } else { col.weak },
                );
                if p.start <= 0 {
                    continue;
                }
                let end = match p.end {
                    Some(e) => e,
                    None => snap.now,
                };
                let (s, e) = (p.start as f64, end as f64);
                if e < win.t0 || s > win.t1 {
                    continue;
                }
                let x0 = x_of(s.max(win.t0)).max(plot_x0);
                let x1 = x_of(e.min(win.t1)).min(plot_x0 + plot_w).max(x0 + 2.0);
                let bar =
                    Rect::from_min_max(pos2(x0, row.top() + 3.0), pos2(x1, row.bottom() - 3.0));
                // 終了の記録が無いのに実行中でもないもの (前の起動など) は薄く
                let fill = if p.alive {
                    col.alive
                } else if p.end.is_none() {
                    col.edge.gamma_multiply(0.25)
                } else {
                    col.edge.gamma_multiply(0.7)
                };
                painter.rect(
                    bar,
                    CornerRadius::same(2),
                    fill,
                    Stroke::NONE,
                    StrokeKind::Inside,
                );
            }
        });
    let body = Rect::from_min_max(
        pos2(plot_x0, body_top),
        pos2(plot_x0 + plot_w, out.inner_rect.bottom()),
    );

    // ---- 拡大・縮小・移動・クリック ----
    let area = Rect::from_min_max(pos2(plot_x0, head.top()), body.max);
    let resp = ui.interact(
        area,
        ui.scope_id().with("timeline_input"),
        Sense::click_and_drag(),
    );
    if resp.hovered() {
        let zoom = ui.input(|i| i.zoom_delta());
        if zoom != 1.0
            && let Some(p) = resp.hover_pos()
        {
            let at = win.t0 + ((p.x - plot_x0) / plot_w) as f64 * win.span();
            let span = (win.span() / zoom as f64).max(FILETIME_SEC as f64);
            let frac = (at - win.t0) / win.span();
            win.t0 = at - frac * span;
            win.t1 = win.t0 + span;
        }
    }
    if resp.dragged() {
        let dt = -(resp.drag_delta().x / plot_w) as f64 * win.span();
        win.t0 += dt;
        win.t1 += dt;
    }
    if resp.double_clicked() {
        *win = Window::full(snap);
    }
    let pointer = resp.hover_pos();
    let hit = pointer.and_then(|pt| {
        visible
            .iter()
            .find(|(r, _)| r.top() <= pt.y && pt.y < r.bottom())
            .map(|&(_, i)| i)
    });
    let mut clicked = None;
    if let Some(i) = hit {
        let p = &snap.procs[i];
        let mut tip = format!("{}\nPID {}  開始 {}", p.label(), p.pid, p.start_text);
        match &p.end_text {
            Some(e) => tip.push_str(&format!("\n終了 {e}")),
            None if p.alive => tip.push_str("\n実行中"),
            None => tip.push_str("\n終了の記録なし"),
        }
        if resp.clicked() {
            clicked = Some(i);
        }
        resp.on_hover_text(tip);
    }
    clicked
}

fn draw_hist(
    painter: &egui::Painter,
    h: &Histogram,
    win: &Window,
    plot_x0: f32,
    plot_w: f32,
    head: Rect,
    col: &Colors,
) {
    let n = h.files.len();
    if n == 0 {
        return;
    }
    let size = h.bucket() as f64;
    // 見ている範囲の棒だけで最大値を取る
    let first = (((win.t0 - h.from as f64) / size).floor().max(0.0)) as usize;
    let last = ((((win.t1 - h.from as f64) / size).ceil()) as usize).min(n);
    if first >= last {
        return;
    }
    let max = (first..last)
        .map(|i| h.files[i] + h.regs[i])
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let base = head.bottom() - 2.0;
    // 1 つの山だけが目立たないよう平方根で描く
    let scale = (HIST_H - 8.0) / max.sqrt();
    let span = (win.t1 - win.t0).max(1.0);
    for i in first..last {
        let t0 = h.from as f64 + i as f64 * size;
        let x0 = plot_x0 + ((t0 - win.t0) / span) as f32 * plot_w;
        let x1 = plot_x0 + ((t0 + size - win.t0) / span) as f32 * plot_w;
        let (x0, x1) = (x0.max(plot_x0), x1.min(plot_x0 + plot_w));
        if x1 <= x0 {
            continue;
        }
        let w = (x1 - x0).max(1.0);
        let total = (h.files[i] + h.regs[i]) as f32;
        let height = total.sqrt() * scale;
        let hf = if total > 0.0 {
            height * h.files[i] as f32 / total
        } else {
            0.0
        };
        let hr = height - hf;
        let fill = |top: f32, height: f32, c: Color32| {
            if height > 0.0 {
                painter.rect_filled(
                    Rect::from_min_size(pos2(x0, top - height), vec2(w, height)),
                    0.0,
                    c,
                );
            }
        };
        fill(base, hf, col.file);
        fill(base - hf, hr, col.reg);
    }
    painter.text(
        pos2(plot_x0 + plot_w, head.top() + AXIS_H + 2.0),
        Align2::RIGHT_TOP,
        format!(
            "最大 {} 件 / {} (高さは平方根)",
            max as u64,
            duration_text(h.bucket())
        ),
        FontId::proportional(10.0),
        col.weak,
    );
}

fn duration_text(ft: i64) -> String {
    let s = ft / FILETIME_SEC;
    if s >= 3600 {
        format!("{:.1} 時間", s as f64 / 3600.0)
    } else if s >= 60 {
        format!("{:.1} 分", s as f64 / 60.0)
    } else {
        format!("{} 秒", s.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks() {
        assert_eq!(tick_step(60.0), 10);
        assert_eq!(tick_step(3600.0), 600);
        assert_eq!(tick_step(86_400.0), 3 * 3600);
        assert_eq!(tick_step(7.0 * 86_400.0), 86_400);
    }
}
