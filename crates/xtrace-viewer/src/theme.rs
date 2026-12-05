//! 見た目: 配色 (ライト / ダーク。Windows の設定に合わせる)・フォント・余白と、
//! 何度も使う部品 (切り替えボタン・札・見出し付きの枠・数字のカード)。

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Margin, Response,
    RichText, Sense, Stroke, TextStyle, Theme, Ui, Vec2, pos2, vec2,
};

/// 表の行と見出しの高さ
pub const ROW_H: f32 = 24.0;
pub const HEAD_H: f32 = 26.0;

/// 角の丸み
const R: u8 = 8;
const R_CARD: u8 = 12;

/// 1 つのテーマの色
#[derive(Clone, Copy)]
pub struct Palette {
    /// 中央の背景
    pub bg: Color32,
    /// 上・左の帯、枠、カードの面
    pub surface: Color32,
    /// 入力欄・切り替えボタンの地
    pub field: Color32,
    pub border: Color32,
    pub text: Color32,
    pub weak: Color32,
    pub accent: Color32,
    /// 選んだ行の地と字
    pub sel_bg: Color32,
    pub sel_fg: Color32,
    pub warn_bg: Color32,
    pub warn_fg: Color32,
    pub danger_bg: Color32,
    pub danger_fg: Color32,
    /// 札: ファイル (青)・レジストリ (橙)・通信 (緑)・ICMP (紫)
    pub file: (Color32, Color32),
    pub reg: (Color32, Color32),
    pub net: (Color32, Color32),
    pub icmp: (Color32, Color32),
    pub ok: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

pub const LIGHT: Palette = Palette {
    bg: rgb(0xf3, 0xf4, 0xf7),
    surface: rgb(0xff, 0xff, 0xff),
    field: rgb(0xee, 0xf0, 0xf4),
    border: rgb(0xe3, 0xe6, 0xeb),
    text: rgb(0x1f, 0x24, 0x30),
    weak: rgb(0x7b, 0x83, 0x94),
    accent: rgb(0x2f, 0x6f, 0xed),
    sel_bg: rgb(0xe3, 0xec, 0xfd),
    sel_fg: rgb(0x1a, 0x4f, 0xbf),
    warn_bg: rgb(0xff, 0xf1, 0xdc),
    warn_fg: rgb(0xa3, 0x5b, 0x00),
    danger_bg: rgb(0xfd, 0xe7, 0xe7),
    danger_fg: rgb(0xb4, 0x23, 0x18),
    file: (rgb(0xe7, 0xf0, 0xff), rgb(0x24, 0x59, 0xc7)),
    reg: (rgb(0xff, 0xf1, 0xe3), rgb(0xb3, 0x5a, 0x00)),
    net: (rgb(0xe6, 0xf7, 0xef), rgb(0x13, 0x80, 0x4f)),
    icmp: (rgb(0xf1, 0xe9, 0xff), rgb(0x6b, 0x34, 0xc9)),
    ok: rgb(0x22, 0xa0, 0x6b),
};

pub const DARK: Palette = Palette {
    bg: rgb(0x15, 0x17, 0x1c),
    surface: rgb(0x1c, 0x1f, 0x26),
    field: rgb(0x26, 0x2a, 0x33),
    border: rgb(0x2c, 0x31, 0x3b),
    text: rgb(0xdf, 0xe3, 0xea),
    weak: rgb(0x8a, 0x90, 0xa0),
    accent: rgb(0x5b, 0x8d, 0xef),
    sel_bg: rgb(0x24, 0x34, 0x5a),
    sel_fg: rgb(0xcf, 0xe0, 0xff),
    warn_bg: rgb(0x3d, 0x2c, 0x1a),
    warn_fg: rgb(0xff, 0xbf, 0x80),
    danger_bg: rgb(0x45, 0x22, 0x22),
    danger_fg: rgb(0xff, 0xa8, 0xa8),
    file: (rgb(0x22, 0x31, 0x4f), rgb(0x9c, 0xc0, 0xff)),
    reg: (rgb(0x3d, 0x2c, 0x1a), rgb(0xff, 0xbf, 0x80)),
    net: (rgb(0x19, 0x36, 0x2a), rgb(0x7f, 0xe0, 0xb0)),
    icmp: (rgb(0x33, 0x27, 0x4d), rgb(0xcd, 0xb3, 0xff)),
    ok: rgb(0x4a, 0xd0, 0x8f),
};

/// 今のテーマの色
pub fn pal(ui: &Ui) -> &'static Palette {
    if ui.visuals().dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

/// フォントと両方のテーマの見た目を入れる (起動時に 1 回)
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    for (theme, p) in [(Theme::Light, &LIGHT), (Theme::Dark, &DARK)] {
        ctx.style_mut_of(theme, |s| style(s, p));
    }
}

/// Windows のフォントを読む (無いものは飛ばす)。和文は Yu Gothic UI → Meiryo UI、
/// 欧文は Segoe UI、等幅は Cascadia Mono → Consolas。足りない字は egui が OS のフォントで補う
fn fonts() -> FontDefinitions {
    let mut defs = FontDefinitions::default();
    let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()) + r"\Fonts\";
    let mut load = |name: &str, file: &str, index: u32| -> Option<String> {
        let bytes = std::fs::read(format!("{dir}{file}")).ok()?;
        let mut d = FontData::from_owned(bytes);
        d.index = index;
        defs.font_data.insert(name.into(), d.into());
        Some(name.into())
    };
    let latin = load("Segoe UI", "segoeui.ttf", 0);
    let latin_bold = load("Segoe UI Bold", "segoeuib.ttf", 0);
    let jp = load("Yu Gothic UI", "YuGothM.ttc", 1).or_else(|| load("Meiryo UI", "meiryo.ttc", 2));
    let jp_bold = load("Yu Gothic UI Bold", "YuGothB.ttc", 1);
    let mono =
        load("Cascadia Mono", "CascadiaMono.ttf", 0).or_else(|| load("Consolas", "consola.ttf", 0));

    let prop: Vec<String> = [latin.clone(), jp.clone()].into_iter().flatten().collect();
    let fam = defs.families.entry(FontFamily::Proportional).or_default();
    for (i, f) in prop.iter().enumerate() {
        fam.insert(i, f.clone());
    }
    let monos: Vec<String> = [mono, jp.clone()].into_iter().flatten().collect();
    let fam = defs.families.entry(FontFamily::Monospace).or_default();
    for (i, f) in monos.iter().enumerate() {
        fam.insert(i, f.clone());
    }
    // 太字 (見出し・数字のカード)。無ければ普通の字
    let mut bold: Vec<String> = [latin_bold, jp_bold].into_iter().flatten().collect();
    bold.extend(prop);
    bold.extend(defs.families[&FontFamily::Proportional].clone());
    defs.families.insert(FontFamily::Name("bold".into()), bold);
    defs
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name("bold".into())
}

/// 太字の文字
pub fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, bold_family()))
}

fn style(s: &mut egui::Style, p: &Palette) {
    use FontFamily::{Monospace, Proportional};
    s.text_styles = [
        (TextStyle::Small, FontId::new(11.5, Proportional)),
        (TextStyle::Body, FontId::new(14.0, Proportional)),
        (TextStyle::Button, FontId::new(13.5, Proportional)),
        (TextStyle::Heading, FontId::new(21.0, bold_family())),
        (TextStyle::Monospace, FontId::new(13.0, Monospace)),
    ]
    .into();
    let sp = &mut s.spacing;
    sp.item_spacing = vec2(8.0, 6.0);
    sp.button_padding = vec2(10.0, 4.0);
    sp.interact_size = vec2(36.0, 26.0);
    sp.menu_margin = Margin::same(8);
    sp.window_margin = Margin::same(12);
    sp.combo_height = 320.0;

    let v = &mut s.visuals;
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(R_CARD);
    v.menu_corner_radius = CornerRadius::same(R);
    v.faint_bg_color = p.field;
    v.extreme_bg_color = p.field;
    v.text_edit_bg_color = Some(p.field);
    v.override_text_color = None;
    v.weak_text_color = Some(p.weak);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn_fg;
    v.error_fg_color = p.danger_fg;
    v.selection.bg_fill = p.sel_bg;
    v.selection.stroke = Stroke::new(1.0, p.sel_fg);
    v.indent_has_left_vline = false;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = CornerRadius::same(R);
    for (wv, fill) in [
        (&mut w.inactive, p.field),
        (&mut w.hovered, p.sel_bg),
        (&mut w.active, p.sel_bg),
        (&mut w.open, p.field),
    ] {
        wv.bg_fill = fill;
        wv.weak_bg_fill = fill;
        wv.bg_stroke = Stroke::NONE;
        wv.corner_radius = CornerRadius::same(R);
        wv.expansion = 0.0;
    }
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.fg_stroke = Stroke::new(1.5, p.sel_fg);
    w.active.fg_stroke = Stroke::new(1.5, p.sel_fg);
    w.open.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.bg_stroke = Stroke::new(1.0, p.accent.gamma_multiply(0.35));

    let t = &mut v.table;
    t.striped = true;
    t.stripe_fill = Some(p.field.gamma_multiply(0.55));
    t.header_fill = Color32::TRANSPARENT;
    t.hovered_row_fill = Some(p.sel_bg.gamma_multiply(0.6));
    t.selected_row_fill = Some(p.sel_bg);
    t.header_stroke = Stroke::new(1.0, p.border);
    t.row_stroke = Stroke::NONE;
    t.column_stroke = Stroke::NONE;
    t.cell_margin = Margin::symmetric(8, 2);
}

/// 横並びの切り替え (1 つだけ選ぶ)。選び直したら true
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, current: &mut T, items: &[(T, String)]) -> bool {
    let p = pal(ui);
    let mut changed = false;
    Frame::new()
        .fill(p.field)
        .corner_radius(CornerRadius::same(R + 1))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (value, label) in items {
                    let on = *current == *value;
                    let text = if on {
                        RichText::new(label).color(p.text).strong()
                    } else {
                        RichText::new(label).color(p.weak)
                    };
                    let btn = egui::Button::new(text)
                        .fill(if on { p.surface } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(R - 1))
                        .min_size(vec2(0.0, 24.0));
                    let r = ui.add(btn);
                    if on {
                        // 選んでいるものに薄い影
                        ui.painter().rect_stroke(
                            r.rect,
                            CornerRadius::same(R - 1),
                            Stroke::new(1.0, p.border),
                            egui::StrokeKind::Outside,
                        );
                    }
                    if r.clicked() && !on {
                        *current = *value;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// 札の種類
#[derive(Clone, Copy)]
pub enum Tone {
    Plain,
    File,
    Reg,
    Net,
    Icmp,
    Warn,
    Danger,
}

fn tone(p: &Palette, t: Tone) -> (Color32, Color32) {
    match t {
        Tone::Plain => (p.field, p.weak),
        Tone::File => p.file,
        Tone::Reg => p.reg,
        Tone::Net => p.net,
        Tone::Icmp => p.icmp,
        Tone::Warn => (p.warn_bg, p.warn_fg),
        Tone::Danger => (p.danger_bg, p.danger_fg),
    }
}

/// 丸い小さな札
pub fn badge(ui: &mut Ui, text: impl Into<String>, t: Tone) -> Response {
    let (bg, fg) = tone(pal(ui), t);
    let galley =
        ui.painter()
            .layout_no_wrap(text.into(), FontId::new(11.5, FontFamily::Proportional), fg);
    let size = galley.size() + vec2(14.0, 4.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(size.x, size.y.max(18.0)), Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, CornerRadius::same(255), bg);
        let pos = pos2(rect.min.x + 7.0, rect.center().y - galley.size().y / 2.0);
        ui.painter().galley(pos, galley, fg);
    }
    resp
}

/// 件数を短く (1234 → 1.2k)
pub fn short_count(n: u64) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=9_999 => format!("{:.1}k", n as f64 / 1e3),
        10_000..=999_999 => format!("{}k", n / 1_000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

/// 面の枠 (白地・角丸・細い線)
pub fn panel_frame(ui: &Ui) -> Frame {
    let p = pal(ui);
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(R_CARD))
        .inner_margin(Margin::same(12))
}

/// 数字のカード (見出し・大きな数字・小さな補足)
pub fn card(ui: &mut Ui, width: f32, title: &str, value: &str, note: &str, t: Option<Tone>) {
    let p = pal(ui);
    panel_frame(ui)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(width - 30.0);
            ui.label(RichText::new(title).size(11.5).color(p.weak));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                // 数字は普通の色、補足に色を付ける (ICMP のエラーなど)
                ui.label(bold(value, 22.0).color(p.text));
                if !note.is_empty() {
                    let color = t.map_or(p.weak, |t| tone(p, t).1);
                    ui.label(RichText::new(note).size(12.0).color(color));
                }
            });
        });
}

/// 上・左・下の帯の枠
pub fn bar_frame(ui_or_ctx: &egui::Context, margin: Margin) -> Frame {
    let p = pal_ctx(ui_or_ctx);
    Frame::new().fill(p.surface).inner_margin(margin)
}

/// 中央の枠
pub fn central_frame(ctx: &egui::Context) -> Frame {
    let p = pal_ctx(ctx);
    Frame::new()
        .fill(p.bg)
        .inner_margin(Margin::symmetric(20, 14))
}

/// 枠のない、アイコンだけのボタン (左端の列・小さな操作)
pub fn icon_button(ui: &mut Ui, icon: &str, on: bool, size: f32) -> Response {
    let p = pal(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if on {
            p.sel_bg
        } else if resp.hovered() {
            p.field
        } else {
            Color32::TRANSPARENT
        };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(R + 1), bg);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            icon,
            FontId::new(size * 0.48, FontFamily::Proportional),
            if on { p.accent } else { p.weak },
        );
    }
    resp
}

/// 「⌘K」のようなキーの印
pub fn kbd(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    Frame::new()
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(5, 0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).color(p.weak));
        });
}

/// 札を右端 `right` に揃えて描き、札の左端の x を返す
pub fn paint_badge(
    painter: &egui::Painter,
    p: &Palette,
    right: f32,
    cy: f32,
    text: String,
    t: Tone,
) -> f32 {
    let (bg, fg) = tone(p, t);
    let galley = painter.layout_no_wrap(text, FontId::new(11.0, FontFamily::Proportional), fg);
    let size = galley.size() + vec2(12.0, 3.0);
    let rect = egui::Rect::from_min_size(pos2(right - size.x, cy - size.y / 2.0), size);
    painter.rect_filled(rect, CornerRadius::same(255), bg);
    painter.galley(
        pos2(rect.min.x + 6.0, cy - galley.size().y / 2.0),
        galley,
        fg,
    );
    rect.min.x
}

/// 今のテーマの色 (Ui が無い所から)
pub fn pal_ctx(ctx: &egui::Context) -> &'static Palette {
    if ctx.theme() == Theme::Dark {
        &DARK
    } else {
        &LIGHT
    }
}
