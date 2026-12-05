//! 左端の「イメージ」: 実行ファイル (イメージ) ごとにプロセスをまとめて一覧にし、
//! 選んだイメージで動いたすべてのプロセスの通信と、そのプロセスの一覧を出す。

use std::{collections::HashMap, sync::Arc};

use egui::{Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::{App, ImageKey, ListMode, View, data, theme};

/// 1 つの実行ファイルで動いたプロセスのまとめ
pub struct ImageEntry {
    /// NT パス (最初に出てきたものの書き方)
    pub path: String,
    /// 比べるための小文字のパス
    pub key: String,
    pub name: String,
    /// プロセス番号 (起動の順)
    pub procs: Vec<usize>,
    pub alive: usize,
    pub nets: u64,
    pub files: u64,
    pub regs: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImageSort {
    /// 通信の多い順
    Nets,
    /// プロセスの多い順
    Procs,
    Name,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImageTab {
    Network,
    Procs,
}

pub struct ImageState {
    /// 選んだイメージ (小文字のパス)
    pub sel: Option<String>,
    pub query: String,
    pub sort: ImageSort,
    pub tab: ImageTab,
    /// 一覧 (作った時の generation)
    list: Option<(u64, Arc<Vec<ImageEntry>>)>,
    /// 一覧を選んだ行までスクロールする
    pub scroll: bool,
}

impl Default for ImageState {
    fn default() -> Self {
        Self {
            sel: None,
            query: String::new(),
            sort: ImageSort::Nets,
            tab: ImageTab::Network,
            list: None,
            scroll: false,
        }
    }
}

/// プロセスを実行ファイル (大文字・小文字は区別しない) ごとにまとめる。パスの分からないものは除く
pub fn group(procs: &[data::Proc]) -> Vec<ImageEntry> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut v: Vec<ImageEntry> = Vec::new();
    for (i, p) in procs.iter().enumerate() {
        if p.image.is_empty() {
            continue;
        }
        let key = p.image.to_lowercase();
        let k = *index.entry(key.clone()).or_insert_with(|| {
            v.push(ImageEntry {
                path: p.image.clone(),
                key,
                name: p.name.clone(),
                procs: Vec::new(),
                alive: 0,
                nets: 0,
                files: 0,
                regs: 0,
            });
            v.len() - 1
        });
        let e = &mut v[k];
        e.procs.push(i);
        e.alive += usize::from(p.alive);
        e.nets += p.nets;
        e.files += p.files;
        e.regs += p.regs;
    }
    v
}

/// 並べ替えと絞り込みをした行 (一覧の番号)
pub fn order(list: &[ImageEntry], sort: ImageSort, query: &str) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut v: Vec<usize> = (0..list.len())
        .filter(|&i| q.is_empty() || list[i].key.contains(&q))
        .collect();
    let name = |i: usize| list[i].name.to_lowercase();
    match sort {
        ImageSort::Nets => v.sort_by(|&a, &b| {
            list[b]
                .nets
                .cmp(&list[a].nets)
                .then_with(|| name(a).cmp(&name(b)))
        }),
        ImageSort::Procs => v.sort_by(|&a, &b| {
            list[b]
                .procs
                .len()
                .cmp(&list[a].procs.len())
                .then_with(|| name(a).cmp(&name(b)))
        }),
        ImageSort::Name => v.sort_by(|&a, &b| {
            name(a)
                .cmp(&name(b))
                .then_with(|| list[a].key.cmp(&list[b].key))
        }),
    }
    v
}

impl App {
    fn image_entries(&mut self) -> Option<Arc<Vec<ImageEntry>>> {
        let snap = self.snap.as_ref()?;
        if self
            .img
            .list
            .as_ref()
            .is_none_or(|(g, _)| *g != self.generation)
        {
            self.img.list = Some((self.generation, Arc::new(group(&snap.procs))));
        }
        self.img.list.as_ref().map(|(_, l)| l.clone())
    }

    /// プロセスの詳細などからイメージの画面を開く
    pub(crate) fn open_image(&mut self, image: &str) {
        self.img.sel = Some(image.to_lowercase());
        self.img.scroll = true;
        self.view = View::Images;
        self.peer = None;
    }

    /// 左: イメージの一覧
    pub(crate) fn image_list(&mut self, ui: &mut Ui) {
        let Some(list) = self.image_entries() else {
            return;
        };
        let pal = theme::pal(ui);
        let items = [
            (ImageSort::Nets, "通信の多い順".to_owned()),
            (ImageSort::Procs, "プロセス数".to_owned()),
            (ImageSort::Name, "名前".to_owned()),
        ];
        theme::segmented(ui, &mut self.img.sort, &items);
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.img.query)
                .hint_text("🔍 実行ファイルのパスで絞り込み")
                .margin(egui::Margin::symmetric(8, 5))
                .desired_width(f32::INFINITY),
        );
        let rows = order(&list, self.img.sort, &self.img.query);
        ui.label(
            RichText::new(format!("{} 個の実行ファイル", rows.len()))
                .size(12.0)
                .color(pal.weak),
        );
        ui.add_space(2.0);
        let row_h = 42.0;
        let mut area = egui::ScrollArea::vertical()
            .id_salt("image_list")
            .auto_shrink(false);
        if std::mem::take(&mut self.img.scroll)
            && let Some(pos) = self
                .img
                .sel
                .as_ref()
                .and_then(|s| rows.iter().position(|&i| list[i].key == *s))
        {
            area = area.vertical_scroll_offset((pos as f32 * row_h - 200.0).max(0.0));
        }
        let mut pick = None;
        let sel = self.img.sel.clone();
        ui.spacing_mut().item_spacing.y = 0.0;
        area.show_rows(ui, row_h, rows.len(), |ui, range| {
            for &i in &rows[range] {
                let e = &list[i];
                if image_row(ui, e, sel.as_deref() == Some(e.key.as_str()), row_h) {
                    pick = Some(e.key.clone());
                }
            }
        });
        if let Some(k) = pick
            && self.img.sel.as_deref() != Some(k.as_str())
        {
            self.img.sel = Some(k);
            self.peer = None;
        }
    }

    /// 右: 選んだイメージの通信とプロセス
    pub(crate) fn image_view(&mut self, ui: &mut Ui) {
        let (Some(snap), Some(list)) = (self.snap.clone(), self.image_entries()) else {
            return;
        };
        let pal = theme::pal(ui);
        let Some(e) = self
            .img
            .sel
            .as_ref()
            .and_then(|s| list.iter().find(|e| e.key == *s))
        else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(if self.img.sel.is_some() {
                        "このイメージは表示期間内にありません"
                    } else {
                        "左の一覧から実行ファイル (イメージ) を選んでください"
                    })
                    .color(pal.weak),
                );
            });
            return;
        };
        // 通信 (同じイメージのすべてのプロセス) を読む。プロセスの詳細の「同じイメージのすべて」と共有
        let key: ImageKey = (self.generation, e.key.clone());
        let detail = self
            .image_net
            .as_ref()
            .filter(|(k, _, _)| *k == key)
            .map(|(_, _, d)| d.clone());
        if detail.is_none() && self.image_net_rx.as_ref().is_none_or(|(k, _, _)| *k != key) {
            self.load_image_net(ui.ctx(), key, e.procs.clone());
        }

        ui.horizontal(|ui| {
            ui.heading(theme::bold(&e.name, 21.0));
            theme::badge(
                ui,
                format!("{} プロセス", e.procs.len()),
                theme::Tone::Plain,
            );
            if e.alive > 0 {
                theme::badge(ui, format!("実行中 {}", e.alive), theme::Tone::Net);
            }
        });
        ui.label(RichText::new(&e.path).monospace().color(pal.weak));
        ui.add_space(8.0);
        let hosts = detail
            .as_ref()
            .map_or_else(|| "…".to_owned(), |d| d.hosts.len().to_string());
        let talkers = detail.as_ref().map_or(0, |d| {
            let mut ids: Vec<i64> = d.flows.iter().map(|f| f.process_id).collect();
            ids.sort_unstable();
            ids.dedup();
            ids.len()
        });
        let cards = [
            (
                "プロセス",
                e.procs.len().to_string(),
                format!("実行中 {}", e.alive),
            ),
            ("通信", theme::short_count(e.nets), String::new()),
            (
                "相手",
                hosts,
                if detail.is_some() {
                    format!("通信したプロセス {talkers}")
                } else {
                    String::new()
                },
            ),
            (
                "ファイル / レジストリ",
                theme::short_count(e.files),
                format!("/ {}", theme::short_count(e.regs)),
            ),
        ];
        let gap = 10.0;
        let cw = ((ui.available_width() - gap * 3.0) / 4.0).max(120.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for (t, v, n) in &cards {
                theme::card(ui, cw, t, v, n, None);
            }
        });
        ui.add_space(10.0);
        let name = e.name.clone();
        let procs = e.procs.clone();
        theme::panel_frame(ui).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.horizontal(|ui| {
                let n = detail.as_ref().map_or(0, |d| d.flows.len());
                let items = [
                    (ImageTab::Network, format!("通信 {n}")),
                    (ImageTab::Procs, format!("プロセス {}", procs.len())),
                ];
                theme::segmented(ui, &mut self.img.tab, &items);
                if self.image_net_rx.is_some() {
                    ui.spinner();
                }
            });
            match self.img.tab {
                ImageTab::Network => {
                    ui.horizontal(|ui| {
                        let items = [
                            (ListMode::Grouped, "相手ごと".to_owned()),
                            (ListMode::Timeline, "時系列".to_owned()),
                        ];
                        theme::segmented(ui, &mut self.list_mode, &items);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.filter)
                                .hint_text("🔍 名前・IP で絞り込み")
                                .margin(egui::Margin::symmetric(8, 5))
                                .desired_width(280.0),
                        );
                        if !self.filter.is_empty() && ui.small_button("×").clicked() {
                            self.filter.clear();
                        }
                    });
                    ui.add_space(4.0);
                    if let Some(d) = &detail {
                        for w in &d.warnings {
                            ui.colored_label(ui.visuals().warn_fg_color, w);
                        }
                        if d.truncated {
                            ui.label(
                                RichText::new(format!("先頭 {} 通信まで表示", data::DETAIL_LIMIT))
                                    .weak(),
                            );
                        }
                        self.net_lists(ui, d, true, &name, "all");
                    }
                }
                ImageTab::Procs => {
                    ui.add_space(4.0);
                    if let Some(i) = procs_table(ui, &snap, &procs) {
                        self.select(i, ui.ctx());
                        self.view = View::Detail;
                    }
                }
            }
        });
    }
}

/// 一覧の 1 行 (名前・パス・右に通信とプロセスの数)。クリックされたら true
fn image_row(ui: &mut Ui, e: &ImageEntry, selected: bool, h: f32) -> bool {
    let pal = theme::pal(ui);
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), egui::Sense::click());
    if !ui.is_rect_visible(rect) {
        return false;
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
    let mut right = rect.right() - 6.0;
    if e.nets > 0 {
        right = theme::paint_badge(
            &painter,
            pal,
            right,
            cy,
            format!("N {}", theme::short_count(e.nets)),
            theme::Tone::Net,
        ) - 4.0;
    }
    right = theme::paint_badge(
        &painter,
        pal,
        right,
        cy,
        format!("×{}", e.procs.len()),
        theme::Tone::Plain,
    ) - 4.0;
    let clip = painter.with_clip_rect(egui::Rect::from_min_max(
        rect.min,
        egui::pos2(right - 4.0, rect.max.y),
    ));
    let x = rect.left() + 10.0;
    let (name_font, name_color) = if selected {
        (egui::FontId::new(13.5, theme::bold_family()), pal.sel_fg)
    } else if e.alive > 0 {
        (egui::FontId::proportional(13.5), pal.text)
    } else {
        (egui::FontId::proportional(13.5), pal.weak)
    };
    clip.text(
        egui::pos2(x, cy - 8.0),
        egui::Align2::LEFT_CENTER,
        &e.name,
        name_font,
        name_color,
    );
    // パスは長いので先頭を省いて末尾を見せる
    let dir = e.path.rsplit_once('\\').map_or(e.path.as_str(), |(d, _)| d);
    let max = 46;
    let dir = if dir.chars().count() > max {
        let tail: String = dir
            .chars()
            .rev()
            .take(max)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    } else {
        dir.to_owned()
    };
    clip.text(
        egui::pos2(x, cy + 9.0),
        egui::Align2::LEFT_CENTER,
        dir,
        egui::FontId::monospace(10.5),
        pal.weak,
    );
    resp.on_hover_text(format!(
        "{}\nプロセス {} (実行中 {})\n通信 {} / ファイル {} / レジストリ {}",
        e.path,
        e.procs.len(),
        e.alive,
        e.nets,
        e.files,
        e.regs
    ))
    .clicked()
}

/// このイメージのプロセスの一覧。行をクリックしたらプロセスの番号を返す
fn procs_table(ui: &mut Ui, snap: &data::Snapshot, procs: &[usize]) -> Option<usize> {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    ui.style_mut().interaction.selectable_labels = false;
    let mut picked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .column(Column::initial(200.0).clip(true))
        .column(Column::initial(180.0))
        .column(Column::initial(180.0))
        .column(Column::initial(60.0))
        .column(Column::initial(60.0))
        .column(Column::initial(60.0))
        .column(Column::remainder().clip(true))
        .header(theme::HEAD_H, |mut h| {
            for t in [
                "プロセス",
                "開始",
                "終了",
                "通信",
                "ファイル",
                "レジストリ",
                "コマンドライン",
            ] {
                h.col(|ui| {
                    ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                });
            }
        })
        .body(|body| {
            body.rows(theme::ROW_H, procs.len(), |mut row| {
                let p = &snap.procs[procs[row.index()]];
                row.col(|ui| {
                    let t = RichText::new(format!("{} ({})", p.name, p.pid));
                    ui.label(if p.alive { t } else { t.weak() });
                });
                row.col(|ui| {
                    ui.label(&p.start_text);
                });
                row.col(|ui| {
                    ui.label(p.end_text.as_deref().unwrap_or(if p.alive {
                        "実行中"
                    } else {
                        "—"
                    }));
                });
                for n in [p.nets, p.files, p.regs] {
                    row.col(|ui| {
                        ui.label(n.to_string());
                    });
                }
                row.col(|ui| {
                    let c = p.cmdline.as_deref().unwrap_or("");
                    ui.label(RichText::new(c).monospace()).on_hover_text(c);
                });
                if row.response().clicked() {
                    picked = Some(procs[row.index()]);
                }
            });
        });
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_by_image_ignoring_case() {
        let mk = |pid, image: &str, nets, alive| {
            let mut p = data::Proc::new(pid, pid as i64, Some(image.into()), data::Origin::Logged);
            p.nets = nets;
            p.alive = alive;
            p
        };
        let procs = [
            mk(1, r"\??\C:\Windows\System32\PING.EXE", 3, false),
            mk(2, r"\??\C:\Windows\system32\ping.exe", 2, true),
            mk(3, r"\??\C:\Tools\curl.exe", 9, false),
            mk(4, "", 1, false),
            mk(5, r"\??\C:\Tools\a.exe", 0, false),
        ];
        let g = group(&procs);
        assert_eq!(
            g.len(),
            3,
            "パスの無いものは除き、大文字・小文字は同じとみなす"
        );
        assert_eq!(g[0].procs, [0, 1]);
        assert_eq!((g[0].nets, g[0].alive), (5, 1));
        let names = |v: Vec<usize>| v.into_iter().map(|i| g[i].name.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(order(&g, ImageSort::Nets, "")),
            ["curl.exe", "PING.EXE", "a.exe"]
        );
        assert_eq!(
            names(order(&g, ImageSort::Procs, "")),
            ["PING.EXE", "a.exe", "curl.exe"]
        );
        assert_eq!(
            names(order(&g, ImageSort::Name, "")),
            ["a.exe", "curl.exe", "PING.EXE"]
        );
        assert_eq!(
            names(order(&g, ImageSort::Nets, "TOOLS")),
            ["curl.exe", "a.exe"]
        );
    }
}
