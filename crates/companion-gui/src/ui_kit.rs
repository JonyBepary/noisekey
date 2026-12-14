//! Sanzo Wada high-contrast palette (WCAG AA+/AAA) & Lucide-powered UI kit for `opensk-ble-hub`.
//!
//! - Dark Mode: *Kuro-Sumi* ink canvas (`#0C0E12`), *Charcoal Lacquer* cards (`#181C24`),
//!   *Aizome* deep indigo-blue accent (`#2E6F95` / `#5FA8D3`), *Rokusho* jade green (`#4EB889`),
//!   *Kitsune* warm ochre (`#E09F3E`), *Shu-iro* vermilion (`#C83E3B`), *Washi White* ink (`#F5F2EB`).
//! - Light Mode: *Warm Washi* paper (`#F4F1EA`), pure ivory sidebar/cards (`#FFFFFF`),
//!   *Kon-iro* Japanese indigo (`#1D4E6B`), *Tokiwa* pine (`#196B48`), *Burnt Ochre* (`#A65E00`),
//!   *Enji* deep crimson (`#B52B27`), *Sumi Ink* text (`#181614`).

use egui::{
    Align, Align2, Color32, Context, CornerRadius, CursorIcon, FontData, FontFamily, FontId,
    FontInsert, FontPriority, Frame, InsertFontFamily, Layout, Margin, RichText, Sense, Stroke,
    TextEdit, Ui, Vec2, pos2, vec2,
};
use lucide_icons::{Icon, LUCIDE_FONT_BYTES};

pub const LUCIDE_FAMILY: &str = "lucide";

/// Registers the embedded Lucide TTF icon font onto `ctx` without replacing `craft-ui`'s faces.
pub fn install_lucide_font(ctx: &Context) {
    ctx.add_font(FontInsert {
        name: LUCIDE_FAMILY.to_string(),
        data: FontData::from_static(LUCIDE_FONT_BYTES),
        families: vec![
            InsertFontFamily {
                family: FontFamily::Name(LUCIDE_FAMILY.into()),
                priority: FontPriority::Highest,
            },
            InsertFontFamily {
                family: FontFamily::Proportional,
                priority: FontPriority::Lowest,
            },
        ],
    });
}

pub fn lucide_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(LUCIDE_FAMILY.into()))
}

pub fn icon_str(icon: Icon) -> String {
    char::from(icon).to_string()
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub canvas: Color32,
    pub sidebar: Color32,
    pub topbar: Color32,
    pub card: Color32,
    pub card_subtle: Color32,
    pub input_bg: Color32,
    pub input_border: Color32,
    pub tray: Color32,
    pub border: Color32,
    pub border_subtle: Color32,
    pub nav_active_bg: Color32,
    pub nav_hover_bg: Color32,
    pub btn_sec_bg: Color32,
    pub btn_sec_hover: Color32,
    pub btn_sec_border: Color32,
    pub accent_btn: Color32,
    pub accent_btn_hover: Color32,
    pub accent_fg: Color32,
    pub accent_soft: Color32,
    pub danger: Color32,
    pub danger_hover: Color32,
    pub danger_bg: Color32,
    pub danger_border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub good: Color32,
    pub good_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub bad: Color32,
    pub bad_soft: Color32,
    pub info: Color32,
    pub info_soft: Color32,
    pub purple: Color32,
    pub purple_soft: Color32,
}

impl Palette {
    pub fn for_mode(mode: craft_theme::Mode) -> Self {
        if mode == craft_theme::Mode::Dark {
            // Sanzo Wada Dark: Kuro-Sumi + Aizome + Rokusho + Kitsune + Shu-iro + Washi White
            Self {
                dark: true,
                canvas: Color32::from_rgb(12, 14, 18),       // #0C0E12 Kuro-Sumi
                sidebar: Color32::from_rgb(18, 21, 27),      // #12151B Deep Sumi
                topbar: Color32::from_rgb(18, 21, 27),       // #12151B Deep Sumi
                card: Color32::from_rgb(24, 28, 36),         // #181C24 Charcoal Lacquer
                card_subtle: Color32::from_rgb(18, 21, 28),  // #12151C Recessed Lacquer
                input_bg: Color32::from_rgb(14, 17, 23),     // #0E1117 Ink Well
                input_border: Color32::from_rgb(56, 65, 82), // #384152 Crisp hairline
                tray: Color32::from_rgb(14, 17, 23),         // #0E1117
                border: Color32::from_rgb(45, 51, 64),       // #2D3340
                border_subtle: Color32::from_rgb(34, 40, 52),// #222834
                nav_active_bg: Color32::from_rgb(27, 41, 56),// #1B2938 Deep Aizome tint
                nav_hover_bg: Color32::from_rgb(26, 31, 41), // #1A1F29
                btn_sec_bg: Color32::from_rgb(29, 34, 44),   // #1D222C
                btn_sec_hover: Color32::from_rgb(38, 45, 58),// #262D3A
                btn_sec_border: Color32::from_rgb(62, 71, 89),// #3E4759
                accent_btn: Color32::from_rgb(46, 111, 149), // #2E6F95 Sanzo Wada Aizome (5.4:1 w/ white)
                accent_btn_hover: Color32::from_rgb(58, 130, 172), // #3A82AC
                accent_fg: Color32::from_rgb(106, 180, 219), // #6AB4DB Luminous Asagi (8.6:1 on card)
                accent_soft: Color32::from_rgba_unmultiplied(95, 168, 211, 30),
                danger: Color32::from_rgb(200, 62, 59),      // #C83E3B Sanzo Wada Shu-iro (5.2:1 w/ white)
                danger_hover: Color32::from_rgb(220, 76, 72),// #DC4C48
                danger_bg: Color32::from_rgb(38, 20, 22),    // #261416 Deep Vermilion tint
                danger_border: Color32::from_rgb(122, 46, 48),// #7A2E30
                text_primary: Color32::from_rgb(245, 242, 235),  // #F5F2EB Washi White (16.5:1 AAA)
                text_secondary: Color32::from_rgb(204, 199, 188),// #CCC7BC Warm Stone (10.6:1 AAA)
                text_muted: Color32::from_rgb(154, 149, 140),    // #9A958C Silver Ash (6.0:1 AA+)
                good: Color32::from_rgb(82, 196, 145),       // #52C491 Sanzo Wada Rokusho Jade (8.9:1)
                good_soft: Color32::from_rgba_unmultiplied(82, 196, 145, 26),
                warn: Color32::from_rgb(232, 171, 74),       // #E8AB4A Sanzo Wada Kitsune Ochre (9.2:1)
                warn_soft: Color32::from_rgba_unmultiplied(232, 171, 74, 28),
                bad: Color32::from_rgb(244, 114, 110),       // #F4726E Warm Vermilion ink (7.4:1)
                bad_soft: Color32::from_rgba_unmultiplied(244, 114, 110, 28),
                info: Color32::from_rgb(106, 180, 219),      // #6AB4DB Asagi Sky (8.6:1)
                info_soft: Color32::from_rgba_unmultiplied(106, 180, 219, 26),
                purple: Color32::from_rgb(174, 146, 226),    // #AE92E2 Fujimurasaki Wisteria (7.4:1)
                purple_soft: Color32::from_rgba_unmultiplied(174, 146, 226, 28),
            }
        } else {
            // Sanzo Wada Light: Warm Washi Paper + Kon-iro Indigo + Tokiwa Pine + Enji + Sumi Ink
            Self {
                dark: false,
                canvas: Color32::from_rgb(244, 241, 234),    // #F4F1EA Warm Washi Paper
                sidebar: Color32::from_rgb(251, 249, 245),   // #FBF9F5 Ivory Washi
                topbar: Color32::from_rgb(251, 249, 245),    // #FBF9F5 Ivory Washi
                card: Color32::from_rgb(255, 255, 255),      // #FFFFFF Pure Paper
                card_subtle: Color32::from_rgb(248, 245, 239),// #F8F5EF Soft Stone
                input_bg: Color32::from_rgb(250, 248, 244),  // #FAF8F4
                input_border: Color32::from_rgb(196, 189, 176),// #C4BDB0
                tray: Color32::from_rgb(236, 232, 223),      // #ECE8DF
                border: Color32::from_rgb(218, 212, 200),    // #DAD4C8
                border_subtle: Color32::from_rgb(232, 227, 217),// #E8E3D9
                nav_active_bg: Color32::from_rgb(232, 241, 247),// #E8F1F7 Kon-iro Wash
                nav_hover_bg: Color32::from_rgb(242, 239, 232), // #F2EFE8
                btn_sec_bg: Color32::from_rgb(255, 255, 255),
                btn_sec_hover: Color32::from_rgb(245, 242, 236),
                btn_sec_border: Color32::from_rgb(196, 189, 176),
                accent_btn: Color32::from_rgb(29, 78, 107),  // #1D4E6B Sanzo Wada Kon-iro (8.6:1 AAA w/ white)
                accent_btn_hover: Color32::from_rgb(22, 62, 86), // #163E56
                accent_fg: Color32::from_rgb(29, 78, 107),   // #1D4E6B (8.6:1 AAA on white)
                accent_soft: Color32::from_rgba_unmultiplied(29, 78, 107, 22),
                danger: Color32::from_rgb(181, 43, 39),      // #B52B27 Sanzo Wada Enji (6.1:1 w/ white)
                danger_hover: Color32::from_rgb(152, 34, 31),
                danger_bg: Color32::from_rgb(253, 243, 242), // #FDF3F2
                danger_border: Color32::from_rgb(236, 186, 184),
                text_primary: Color32::from_rgb(24, 22, 20), // #181614 Sumi Ink (17.5:1 AAA)
                text_secondary: Color32::from_rgb(62, 58, 53),// #3E3A35 Graphite (10.8:1 AAA)
                text_muted: Color32::from_rgb(98, 92, 84),   // #625C54 Warm Slate (6.3:1 AA+)
                good: Color32::from_rgb(25, 107, 72),        // #196B48 Tokiwa Pine (6.3:1)
                good_soft: Color32::from_rgba_unmultiplied(25, 107, 72, 20),
                warn: Color32::from_rgb(154, 88, 0),         // #9A5800 Burnt Ochre (5.7:1)
                warn_soft: Color32::from_rgba_unmultiplied(186, 114, 12, 24),
                bad: Color32::from_rgb(181, 43, 39),         // #B52B27 Enji (6.1:1)
                bad_soft: Color32::from_rgba_unmultiplied(181, 43, 39, 20),
                info: Color32::from_rgb(29, 78, 107),        // #1D4E6B Kon-iro (8.6:1)
                info_soft: Color32::from_rgba_unmultiplied(29, 78, 107, 20),
                purple: Color32::from_rgb(91, 62, 150),      // #5B3E96 Kikyo Iris (8.1:1 AAA)
                purple_soft: Color32::from_rgba_unmultiplied(91, 62, 150, 20),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ChipTone {
    Neutral,
    Accent,
    Good,
    Warn,
    Bad,
    Info,
    Purple,
}

impl ChipTone {
    pub fn colors(self, p: Palette) -> (Color32, Color32, Color32) {
        match self {
            ChipTone::Neutral => (p.text_secondary, p.card_subtle, p.border),
            ChipTone::Accent => (p.accent_fg, p.accent_soft, p.accent_fg.gamma_multiply(0.45)),
            ChipTone::Good => (p.good, p.good_soft, p.good.gamma_multiply(0.45)),
            ChipTone::Warn => (p.warn, p.warn_soft, p.warn.gamma_multiply(0.48)),
            ChipTone::Bad => (p.bad, p.bad_soft, p.bad.gamma_multiply(0.45)),
            ChipTone::Info => (p.info, p.info_soft, p.info.gamma_multiply(0.45)),
            ChipTone::Purple => (p.purple, p.purple_soft, p.purple.gamma_multiply(0.45)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Danger,
    SubtleDanger,
    Ghost,
}

/// Crisp `7px` rounded-rectangle button with optional leading Lucide icon.
pub fn ui_button(
    ui: &mut Ui,
    p: Palette,
    kind: BtnKind,
    icon: Option<Icon>,
    label: &str,
) -> bool {
    ui_button_enabled(ui, p, kind, icon, label, true, None)
}

/// Crisp `7px` rounded-rectangle button supporting an explicit disabled state + tooltip.
pub fn ui_button_enabled(
    ui: &mut Ui,
    p: Palette,
    kind: BtnKind,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
    disabled_tip: Option<&str>,
) -> bool {
    let height = 34.0;
    let pad_x = 14.0;
    let icon_gap = 7.0;
    let icon_sz = 14.0;
    let text_font = FontId::proportional(13.0);

    let text_galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), text_font.clone(), Color32::WHITE);
    let icon_w = if icon.is_some() {
        icon_sz + icon_gap
    } else {
        0.0
    };
    let width = (pad_x * 2.0 + icon_w + text_galley.size().x).ceil();

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut resp) = ui.allocate_exact_size(vec2(width, height), sense);
    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();

    let (mut bg, mut border, mut fg) = match kind {
        BtnKind::Primary => (
            if pressed {
                p.accent_btn.gamma_multiply(0.9)
            } else if hovered {
                p.accent_btn_hover
            } else {
                p.accent_btn
            },
            Stroke::NONE,
            Color32::WHITE,
        ),
        BtnKind::Secondary => (
            if hovered { p.btn_sec_hover } else { p.btn_sec_bg },
            Stroke::new(1.0, p.btn_sec_border),
            p.text_primary,
        ),
        BtnKind::Danger => (
            if pressed {
                p.danger.gamma_multiply(0.88)
            } else if hovered {
                p.danger_hover
            } else {
                p.danger
            },
            Stroke::NONE,
            Color32::WHITE,
        ),
        BtnKind::SubtleDanger => (
            if hovered {
                p.bad.gamma_multiply(0.24)
            } else {
                p.bad_soft
            },
            Stroke::new(1.0, p.bad.gamma_multiply(0.48)),
            p.bad,
        ),
        BtnKind::Ghost => (
            if hovered {
                p.nav_hover_bg
            } else {
                Color32::TRANSPARENT
            },
            Stroke::NONE,
            if hovered {
                p.text_primary
            } else {
                p.text_secondary
            },
        ),
    };

    if !enabled {
        bg = p.card_subtle;
        border = Stroke::new(1.0, p.border_subtle);
        fg = p.text_muted.gamma_multiply(0.65);
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect(
            rect,
            CornerRadius::same(7),
            bg,
            border,
            egui::StrokeKind::Inside,
        );
        let mut x = rect.min.x + pad_x;
        let cy = rect.center().y;
        if let Some(ic) = icon {
            painter.text(
                pos2(x + icon_sz * 0.5, cy),
                Align2::CENTER_CENTER,
                icon_str(ic),
                lucide_font(icon_sz),
                fg,
            );
            x += icon_sz + icon_gap;
        }
        painter.text(pos2(x, cy), Align2::LEFT_CENTER, label, text_font, fg);
    }

    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if !enabled
        && let Some(tip) = disabled_tip
    {
        resp = resp.on_hover_text(tip);
    }
    enabled && resp.clicked()
}

/// Compact square icon-only button (`26×26`, `6px` rounded) for inline copy/reveal actions.
pub fn ui_icon_btn(ui: &mut Ui, p: Palette, icon: Icon, tooltip: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
    let hovered = resp.hovered();
    if ui.is_rect_visible(rect) {
        let fill = if hovered {
            p.btn_sec_hover
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            icon_str(icon),
            lucide_font(13.5),
            if hovered { p.text_primary } else { p.text_muted },
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp.on_hover_text(tooltip).clicked()
}

/// High-contrast recessed single-line text input matching Sanzo Wada surfaces with Aizome focus ring
/// and optional `Eye`/`EyeOff` reveal toggle for PINs and Base32 secrets.
pub fn ui_text_input(
    ui: &mut Ui,
    p: Palette,
    value: &mut String,
    placeholder: &str,
    width: f32,
    mono: bool,
    masked_toggle: Option<&mut bool>,
) {
    let has_toggle = masked_toggle.is_some();
    let is_masked = masked_toggle.as_ref().is_some_and(|rev| !**rev);
    let inner_w = if has_toggle {
        (width - 46.0).max(120.0)
    } else {
        (width - 20.0).max(120.0)
    };

    // Draw recessed input container with high-contrast border; highlight border on focus.
    ui.scope(|ui| {
        let vis = ui.visuals_mut();
        vis.extreme_bg_color = p.input_bg;
        vis.override_text_color = Some(p.text_primary);
        vis.widgets.inactive.bg_fill = p.input_bg;
        vis.widgets.inactive.bg_stroke = Stroke::new(1.0, p.input_border);
        vis.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent_fg.gamma_multiply(0.7));
        vis.widgets.active.bg_stroke = Stroke::new(1.5, p.accent_fg);
        vis.selection.bg_fill = p.accent_soft;
        vis.selection.stroke = Stroke::new(1.5, p.accent_fg);
        vis.weak_text_color = Some(p.text_muted);

        let mut edit = TextEdit::singleline(value)
            .hint_text(placeholder)
            .password(is_masked)
            .desired_width(inner_w)
            .margin(Margin::same(0))
            .frame(Frame::NONE);
        if mono {
            edit = edit.font(FontId::monospace(13.0));
        } else {
            edit = edit.font(FontId::proportional(13.0));
        }

        // Measure focus state cleanly via Frame + TextEdit inside
        let id = ui.make_persistent_id(placeholder);
        let focused = ui.ctx().memory(|m| m.has_focus(id));
        let border = if focused {
            Stroke::new(1.5, p.accent_fg)
        } else {
            Stroke::new(1.0, p.input_border)
        };

        let inner_margin = if has_toggle {
            Margin {
                left: 11,
                right: 5,
                top: 4,
                bottom: 4,
            }
        } else {
            Margin {
                left: 11,
                right: 11,
                top: 4,
                bottom: 4,
            }
        };
        let row_w = if has_toggle {
            (width - 16.0).max(150.0)
        } else {
            (width - 22.0).max(120.0)
        };

        Frame::new()
            .fill(p.input_bg)
            .stroke(border)
            .corner_radius(CornerRadius::same(7))
            .inner_margin(inner_margin)
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    vec2(row_w, 26.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.add(edit.id(id));
                        if let Some(revealed) = masked_toggle {
                            let ic = if *revealed { Icon::EyeOff } else { Icon::Eye };
                            let tip = if *revealed {
                                "Hide value"
                            } else {
                                "Reveal value"
                            };
                            if ui_icon_btn(ui, p, ic, tip) {
                                *revealed = !*revealed;
                            }
                        }
                    },
                );
            });
    });
}

/// High-contrast recessed multi-line text area (used for 24-word BIP39 mnemonic restore).
pub fn ui_text_area(
    ui: &mut Ui,
    p: Palette,
    id_salt: &str,
    value: &mut String,
    placeholder: &str,
    rows: usize,
) {
    let id = ui.make_persistent_id(id_salt);
    let focused = ui.ctx().memory(|m| m.has_focus(id));
    let border = if focused {
        Stroke::new(1.5, p.accent_fg)
    } else {
        Stroke::new(1.0, p.input_border)
    };

    ui.scope(|ui| {
        let vis = ui.visuals_mut();
        vis.extreme_bg_color = p.input_bg;
        vis.override_text_color = Some(p.text_primary);
        vis.selection.bg_fill = p.accent_soft;
        vis.weak_text_color = Some(p.text_muted);

        Frame::new()
            .fill(p.input_bg)
            .stroke(border)
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(11, 8))
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(value)
                        .id(id)
                        .hint_text(placeholder)
                        .desired_rows(rows)
                        .desired_width(ui.available_width())
                        .font(FontId::monospace(12.5))
                        .margin(Margin::same(0))
                        .frame(Frame::NONE),
                );
            });
    });
}

/// Non-clickable full-capsule status/capability pill with optional Lucide micro-icon.
pub fn ui_pill(ui: &mut Ui, p: Palette, tone: ChipTone, icon: Option<Icon>, label: &str) {
    let (fg, bg, border) = tone.colors(p);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if let Some(ic) = icon {
                    ui.label(RichText::new(icon_str(ic)).font(lucide_font(12.0)).color(fg));
                }
                ui.label(RichText::new(label).size(11.5).strong().color(fg));
            });
        });
}

/// Soft-tinted rounded-square icon well (`size × size`) with centered Lucide icon.
pub fn paint_icon_well(
    ui: &mut Ui,
    icon: Icon,
    fg: Color32,
    bg: Color32,
    box_size: f32,
    icon_size: f32,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(box_size), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), bg);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            icon_str(icon),
            lucide_font(icon_size),
            fg,
        );
    }
}

pub fn paint_status_dot(ui: &mut Ui, color: Color32, radius: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(radius * 2.0 + 2.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), radius, color);
}

/// Full-width soft-tinted alert banner with Lucide icon, optional transparent command snippet,
/// and optional right-aligned action button.
pub fn ui_banner(
    ui: &mut Ui,
    p: Palette,
    tone: ChipTone,
    icon: Icon,
    message: &str,
    code_snippet: Option<&str>,
    action: Option<(Icon, &str)>,
) -> bool {
    let (fg, bg, border) = tone.colors(p);
    let mut clicked = false;
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let action_reserve = if action.is_some() { 172.0 } else { 0.0 };
            let text_max_w = (ui.available_width() - 32.0 - action_reserve).max(140.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(RichText::new(icon_str(icon)).font(lucide_font(16.0)).color(fg));
                ui.vertical(|ui| {
                    ui.set_max_width(text_max_w);
                    ui.label(
                        RichText::new(message)
                            .size(12.5)
                            .color(if p.dark { p.text_primary } else { p.text_secondary }),
                    );
                });
                if let Some((act_icon, act_label)) = action {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui_button(ui, p, BtnKind::Secondary, Some(act_icon), act_label) {
                            clicked = true;
                        }
                    });
                }
            });
            if let Some(cmd) = code_snippet {
                ui.add_space(8.0);
                Frame::new()
                    .fill(p.input_bg)
                    .stroke(Stroke::new(1.0, p.border_subtle))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            ui.label(
                                RichText::new(icon_str(Icon::Terminal))
                                    .font(lucide_font(12.5))
                                    .color(p.text_muted),
                            );
                            ui.label(
                                RichText::new(cmd)
                                    .size(11.5)
                                    .monospace()
                                    .color(p.text_secondary),
                            );
                        });
                    });
            }
        });
    clicked
}

/// Recessed segmented control tray (`8px` outer, `6px` active segment) with Lucide icons.
pub fn ui_segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    p: Palette,
    items: &[(T, Option<Icon>, &str)],
    current: T,
) -> Option<T> {
    let mut picked = None;
    Frame::new()
        .fill(p.tray)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for &(val, icon, label) in items {
                    let active = val == current;
                    let text_font = FontId::proportional(12.5);
                    let galley = ui
                        .painter()
                        .layout_no_wrap(label.to_string(), text_font.clone(), Color32::WHITE);
                    let icon_w = if icon.is_some() { 18.0 } else { 0.0 };
                    let w = (22.0 + icon_w + galley.size().x).ceil();
                    let (rect, resp) = ui.allocate_exact_size(vec2(w, 28.0), Sense::click());
                    let hovered = resp.hovered();
                    let fill = if active {
                        p.card
                    } else if hovered {
                        p.nav_hover_bg
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if active {
                        Stroke::new(1.0, p.border)
                    } else {
                        Stroke::NONE
                    };
                    let fg = if active {
                        p.text_primary
                    } else if hovered {
                        p.text_secondary
                    } else {
                        p.text_muted
                    };
                    if ui.is_rect_visible(rect) {
                        let painter = ui.painter();
                        painter.rect(
                            rect,
                            CornerRadius::same(6),
                            fill,
                            stroke,
                            egui::StrokeKind::Inside,
                        );
                        let mut x = rect.min.x + 11.0;
                        let cy = rect.center().y;
                        if let Some(ic) = icon {
                            painter.text(
                                pos2(x + 6.5, cy),
                                Align2::CENTER_CENTER,
                                icon_str(ic),
                                lucide_font(13.0),
                                if active { p.accent_fg } else { fg },
                            );
                            x += 18.0;
                        }
                        painter.text(pos2(x, cy), Align2::LEFT_CENTER, label, text_font, fg);
                    }
                    if hovered {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        picked = Some(val);
                    }
                }
            });
        });
    picked
}

/// Sleek 7px-tall rounded progress track with custom semantic fill color.
pub fn ui_progress_bar(ui: &mut Ui, p: Palette, fraction: f32, fill_color: Color32) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, 7.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(4), p.tray);
        let clamped = fraction.clamp(0.0, 1.0);
        if clamped > 0.0 {
            let fill_rect = egui::Rect::from_min_max(
                rect.min,
                pos2(rect.min.x + rect.width() * clamped, rect.max.y),
            );
            painter.rect_filled(fill_rect, CornerRadius::same(4), fill_color);
        }
    }
}

pub fn ui_page_header(ui: &mut Ui, p: Palette, icon: Icon, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        paint_icon_well(ui, icon, p.accent_fg, p.accent_soft, 38.0, 19.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                RichText::new(title)
                    .size(20.0)
                    .strong()
                    .color(p.text_primary),
            );
            ui.label(RichText::new(subtitle).size(12.5).color(p.text_muted));
        });
    });
    ui.add_space(16.0);
}

pub fn ui_card(
    ui: &mut Ui,
    p: Palette,
    icon: Icon,
    title: &str,
    subtitle: Option<&str>,
    add_contents: impl FnOnce(&mut Ui),
) {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(20, 18))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new(icon_str(icon))
                        .font(lucide_font(15.5))
                        .color(p.accent_fg),
                );
                ui.label(
                    RichText::new(title)
                        .size(14.5)
                        .strong()
                        .color(p.text_primary),
                );
            });
            if let Some(sub) = subtitle {
                ui.add_space(3.0);
                ui.label(RichText::new(sub).size(12.0).color(p.text_muted));
            }
            ui.add_space(14.0);
            add_contents(ui);
        });
}

pub fn ui_danger_card(
    ui: &mut Ui,
    p: Palette,
    icon: Icon,
    title: &str,
    subtitle: Option<&str>,
    add_contents: impl FnOnce(&mut Ui),
) {
    Frame::new()
        .fill(p.danger_bg)
        .stroke(Stroke::new(1.0, p.danger_border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(20, 18))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new(icon_str(icon))
                        .font(lucide_font(15.5))
                        .color(p.bad),
                );
                ui.label(RichText::new(title).size(14.5).strong().color(p.bad));
            });
            if let Some(sub) = subtitle {
                ui.add_space(3.0);
                ui.label(RichText::new(sub).size(12.0).color(p.text_muted));
            }
            ui.add_space(14.0);
            add_contents(ui);
        });
}

pub fn ui_row_box(ui: &mut Ui, p: Palette, add_contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(p.card_subtle)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

pub fn ui_metric_tile(
    ui: &mut Ui,
    p: Palette,
    tile_width: f32,
    icon: Icon,
    tone: ChipTone,
    label: &str,
    value: &str,
) {
    let (fg, soft, _) = tone.colors(p);
    let inner_w = (tile_width - 28.0).max(120.0);
    Frame::new()
        .fill(p.card_subtle)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                paint_icon_well(ui, icon, fg, soft, 34.0, 16.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(RichText::new(label).size(10.5).strong().color(p.text_muted));
                    ui.label(
                        RichText::new(value)
                            .size(13.5)
                            .strong()
                            .color(p.text_primary),
                    );
                });
            });
        });
}

pub fn ui_field(
    ui: &mut Ui,
    p: Palette,
    label: &str,
    helper: Option<&str>,
    add_field: impl FnOnce(&mut Ui),
) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.label(
            RichText::new(label)
                .size(12.5)
                .strong()
                .color(p.text_primary),
        );
        if let Some(h) = helper {
            ui.label(RichText::new(h).size(11.5).color(p.text_muted));
        }
        add_field(ui);
    });
}

pub fn ui_divider(ui: &mut Ui, p: Palette) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, 1.0), Sense::hover());
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0, p.border_subtle),
    );
}

pub fn ui_nav_item(
    ui: &mut Ui,
    p: Palette,
    active: bool,
    icon: Icon,
    label: &str,
    hint: &str,
) -> bool {
    let width = ui.available_width();
    let desired = vec2(width, 46.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let hovered = resp.hovered();

    let fill = if active {
        p.nav_active_bg
    } else if hovered {
        p.nav_hover_bg
    } else {
        Color32::TRANSPARENT
    };

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);

        if active {
            let bar = egui::Rect::from_min_max(
                pos2(rect.min.x + 2.0, rect.min.y + 9.0),
                pos2(rect.min.x + 5.0, rect.max.y - 9.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), p.accent_fg);
        }

        let icon_rect = egui::Rect::from_center_size(
            pos2(rect.min.x + 26.0, rect.center().y),
            Vec2::splat(28.0),
        );
        painter.rect_filled(
            icon_rect,
            CornerRadius::same(7),
            if active { p.accent_soft } else { Color32::TRANSPARENT },
        );
        painter.text(
            icon_rect.center(),
            Align2::CENTER_CENTER,
            icon_str(icon),
            lucide_font(15.5),
            if active {
                p.accent_fg
            } else if hovered {
                p.text_primary
            } else {
                p.text_muted
            },
        );

        let title_color = if active {
            p.text_primary
        } else {
            p.text_secondary
        };

        painter.text(
            pos2(rect.min.x + 48.0, rect.min.y + 15.0),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(13.0),
            title_color,
        );
        painter.text(
            pos2(rect.min.x + 48.0, rect.min.y + 31.5),
            Align2::LEFT_CENTER,
            hint,
            FontId::proportional(10.8),
            p.text_muted,
        );
    }

    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp.clicked()
}
