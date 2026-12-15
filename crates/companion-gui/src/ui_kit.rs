//! Native controls with an editorial grid and warm, high-contrast neutrals.

use egui::{
    Align, Align2, Color32, Context, CornerRadius, CursorIcon, FontData, FontFamily, FontId,
    FontInsert, FontPriority, Frame, InsertFontFamily, Layout, Margin, RichText, Sense, Stroke,
    TextEdit, Ui, Vec2, pos2, vec2,
};
use lucide_icons::{Icon, LUCIDE_FONT_BYTES};

pub const LUCIDE_FAMILY: &str = "lucide";
/// Register only the icon alphabet; typography uses the shell's native sans and mono.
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
            Self {
                dark: true,
                canvas: Color32::from_rgb(23, 24, 23),
                sidebar: Color32::from_rgb(27, 28, 26),
                topbar: Color32::from_rgb(26, 27, 25),
                card: Color32::from_rgb(30, 31, 29),
                card_subtle: Color32::from_rgb(26, 27, 25),
                input_bg: Color32::from_rgb(24, 24, 23),
                input_border: Color32::from_rgb(95, 96, 90),
                tray: Color32::from_rgb(26, 27, 25),
                border: Color32::from_rgb(64, 65, 60),
                border_subtle: Color32::from_rgb(50, 51, 47),
                nav_active_bg: Color32::from_rgb(39, 40, 36),
                nav_hover_bg: Color32::from_rgb(34, 35, 32),
                btn_sec_bg: Color32::from_rgb(30, 31, 29),
                btn_sec_hover: Color32::from_rgb(43, 44, 40),
                btn_sec_border: Color32::from_rgb(106, 107, 99),
                accent_btn: Color32::from_rgb(238, 236, 226),
                accent_btn_hover: Color32::from_rgb(249, 248, 240),
                accent_fg: Color32::from_rgb(222, 175, 91),
                accent_soft: Color32::from_rgba_unmultiplied(222, 175, 91, 20),
                danger: Color32::from_rgb(200, 62, 59),
                danger_hover: Color32::from_rgb(220, 76, 72),
                danger_bg: Color32::from_rgb(38, 20, 22),
                danger_border: Color32::from_rgb(122, 46, 48),
                text_primary: Color32::from_rgb(242, 241, 234),
                text_secondary: Color32::from_rgb(207, 206, 195),
                text_muted: Color32::from_rgb(163, 163, 151),
                good: Color32::from_rgb(82, 196, 145),
                good_soft: Color32::from_rgba_unmultiplied(82, 196, 145, 26),
                warn: Color32::from_rgb(232, 171, 74),
                warn_soft: Color32::from_rgba_unmultiplied(232, 171, 74, 28),
                bad: Color32::from_rgb(244, 114, 110),
                bad_soft: Color32::from_rgba_unmultiplied(244, 114, 110, 28),
                info: Color32::from_rgb(106, 180, 219),
                info_soft: Color32::from_rgba_unmultiplied(106, 180, 219, 26),
                purple: Color32::from_rgb(174, 146, 226),
                purple_soft: Color32::from_rgba_unmultiplied(174, 146, 226, 28),
            }
        } else {
            Self {
                dark: false,
                canvas: Color32::from_rgb(246, 245, 239),
                sidebar: Color32::from_rgb(249, 248, 243),
                topbar: Color32::from_rgb(250, 249, 245),
                card: Color32::from_rgb(251, 250, 246),
                card_subtle: Color32::from_rgb(243, 242, 235),
                input_bg: Color32::from_rgb(252, 251, 247),
                input_border: Color32::from_rgb(146, 142, 126),
                tray: Color32::from_rgb(241, 239, 232),
                border: Color32::from_rgb(212, 209, 196),
                border_subtle: Color32::from_rgb(226, 223, 212),
                nav_active_bg: Color32::from_rgb(237, 235, 225),
                nav_hover_bg: Color32::from_rgb(242, 240, 232),
                btn_sec_bg: Color32::from_rgb(251, 250, 246),
                btn_sec_hover: Color32::from_rgb(239, 237, 228),
                btn_sec_border: Color32::from_rgb(132, 128, 112),
                accent_btn: Color32::from_rgb(44, 45, 39),
                accent_btn_hover: Color32::from_rgb(61, 62, 53),
                accent_fg: Color32::from_rgb(126, 81, 15),
                accent_soft: Color32::from_rgba_unmultiplied(142, 109, 48, 18),
                danger: Color32::from_rgb(181, 43, 39),
                danger_hover: Color32::from_rgb(152, 34, 31),
                danger_bg: Color32::from_rgb(253, 243, 242),
                danger_border: Color32::from_rgb(236, 186, 184),
                text_primary: Color32::from_rgb(40, 41, 36),
                text_secondary: Color32::from_rgb(66, 67, 58),
                text_muted: Color32::from_rgb(101, 101, 88),
                good: Color32::from_rgb(25, 107, 72),
                good_soft: Color32::from_rgba_unmultiplied(25, 107, 72, 20),
                warn: Color32::from_rgb(154, 88, 0),
                warn_soft: Color32::from_rgba_unmultiplied(186, 114, 12, 24),
                bad: Color32::from_rgb(181, 43, 39),
                bad_soft: Color32::from_rgba_unmultiplied(181, 43, 39, 20),
                info: Color32::from_rgb(29, 78, 107),
                info_soft: Color32::from_rgba_unmultiplied(29, 78, 107, 20),
                purple: Color32::from_rgb(91, 62, 150),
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

/// Flat solid/outline controls. State changes never move the label.
pub fn ui_button(
    ui: &mut Ui,
    p: Palette,
    kind: BtnKind,
    icon: Option<Icon>,
    label: &str,
) -> bool {
    ui_button_enabled(ui, p, kind, icon, label, true, None)
}

/// The same control with a disabled state and an optional reason.
pub fn ui_button_enabled(
    ui: &mut Ui,
    p: Palette,
    kind: BtnKind,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
    disabled_tip: Option<&str>,
) -> bool {
    let height = 38.0;
    let pad_x = 13.0;
    let icon_gap = 8.0;
    let icon_sz = 14.0;
    let icon_well = 14.0;
    // Measure once. The same egui galley is reused at paint time.
    let text_galley = ui.painter().layout_no_wrap(
        label.into(),
        FontId::proportional(13.5),
        Color32::PLACEHOLDER,
    );
    let icon_w = if icon.is_some() {
        icon_well + icon_gap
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
                if p.dark {
                    Color32::from_rgb(210, 208, 198)
                } else {
                    Color32::from_rgb(29, 30, 25)
                }
            } else if hovered {
                p.accent_btn_hover
            } else {
                p.accent_btn
            },
            Stroke::NONE,
            p.canvas,
        ),
        BtnKind::Secondary => (
            if pressed {
                p.nav_active_bg
            } else if hovered {
                p.btn_sec_hover
            } else {
                p.btn_sec_bg
            },
            Stroke::new(
                1.0,
                if hovered {
                    p.text_primary
                } else {
                    p.btn_sec_border
                },
            ),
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
        fg = p.text_muted;
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect(rect, 2, bg, border, egui::StrokeKind::Inside);
        let mut x = rect.min.x + pad_x;
        let cy = rect.center().y;
        if let Some(ic) = icon {
            painter.text(
                pos2(x + icon_well * 0.5, cy),
                Align2::CENTER_CENTER,
                icon_str(ic),
                lucide_font(icon_sz),
                fg,
            );
            x += icon_well + icon_gap;
        }
        let label_y = cy - text_galley.size().y * 0.5;
        painter.galley(pos2(x, label_y), text_galley, fg);
    }

    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if !enabled && let Some(tip) = disabled_tip {
        resp = resp.on_hover_text(tip);
    }
    control_info(ui, p, &resp, label, enabled, None);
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
        ui.painter().rect_filled(rect, CornerRadius::same(2), fill);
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
    control_info(ui, p, &resp, tooltip, true, None);
    resp.on_hover_text(tooltip).clicked()
}

/// High-contrast single-line text input with a clear focus ring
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
    let width = width.min(ui.available_width());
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
            .corner_radius(CornerRadius::same(2))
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
            .corner_radius(CornerRadius::same(2))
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
        .corner_radius(CornerRadius::same(2))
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
        painter.rect_filled(rect, CornerRadius::same(2), bg);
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
        .corner_radius(CornerRadius::same(2))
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
                    .corner_radius(CornerRadius::same(2))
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
        .corner_radius(CornerRadius::same(2))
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
                            CornerRadius::same(2),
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
                    control_info(ui, p, &resp, label, true, Some(active));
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
        painter.rect_filled(rect, CornerRadius::same(2), p.tray);
        let clamped = fraction.clamp(0.0, 1.0);
        if clamped > 0.0 {
            let fill_rect = egui::Rect::from_min_max(
                rect.min,
                pos2(rect.min.x + rect.width() * clamped, rect.max.y),
            );
            painter.rect_filled(fill_rect, CornerRadius::same(2), fill_color);
        }
    }
}

pub fn ui_page_header(
    ui: &mut Ui,
    p: Palette,
    title: &str,
    subtitle: &str,
    progress: f32,
    icon: Icon,
) {
    let overview = matches!(icon, Icon::LayoutDashboard);
    let width = ui.available_width();
    let spacious = width >= 625.0;
    let art_width = if overview {
        (width * 0.45).min(310.0)
    } else if spacious {
        183.0
    } else {
        108.0
    };
    let inset = 19.0;
    let text_w = (width - art_width - 2.0 * inset).max(160.0);
    let painter = ui.painter().clone();
    let sub = painter.layout(
        subtitle.into(),
        FontId::proportional(14.0),
        p.text_secondary,
        text_w,
    );
    let title_sz = if overview && spacious {
        36.0
    } else if spacious {
        30.0
    } else {
        26.0
    };
    let heading = if overview { "Device overview" } else { title };
    let label = painter.layout(
        heading.into(),
        FontId::proportional(title_sz),
        p.text_primary,
        text_w,
    );
    let index = match icon {
        Icon::LayoutDashboard => "01  /  LOCAL WORKSPACE",
        Icon::Clock => "02  /  TIME-BASED AUTHENTICATION",
        Icon::KeyRound => "03  /  PUBLIC-KEY CREDENTIALS",
        Icon::QrCode => "04  /  TRUSTED DEVICES",
        Icon::HardDrive => "05  /  BACKUP & RESTORE",
        Icon::ShieldCheck => "06  /  VERIFICATION & PREFERENCES",
        _ => "NOISE KEY",
    };
    let copy_h = label.size().y + sub.size().y + 30.0;
    let desired: f32 = if overview {
        if spacious { 194.0 } else { 152.0 }
    } else if spacious {
        112.0
    } else {
        102.0
    };
    let height = desired.max(copy_h + 32.0);
    let (header, response) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::Role::Label, true, format!("{heading}. {subtitle}"))
    });
    let art = egui::Rect::from_min_max(
        pos2(header.right() - art_width - 13.0, header.top() + 10.0),
        header.right_bottom() - vec2(13.0, 10.0),
    );
    crate::brand::header_backdrop(ui, header, art, p);
    painter.rect_stroke(
        header,
        CornerRadius::same(2),
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    crate::brand::plate(ui, art, p, progress);
    let mut pos = pos2(header.left() + inset, header.center().y - copy_h * 0.5);
    let mut meta =
        egui::text::LayoutJob::simple(index.into(), FontId::monospace(10.0), p.text_muted, text_w);
    meta.sections[0].format.extra_letter_spacing = 0.7;
    painter.galley(pos, painter.layout_job(meta), p.text_muted);
    pos.y += 22.0;
    let next = pos + vec2(0.0, label.size().y + 8.0);
    painter.galley(pos, label, p.text_primary);
    painter.galley(next, sub, p.text_secondary);
    ui.add_space(8.0);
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
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(
            20,
            if ui.available_width() < 560.0 { 14 } else { 18 },
        ))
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
                        .size(16.0)
                        .strong()
                        .color(p.text_primary),
                );
            });
            if let Some(sub) = subtitle {
                ui.add_space(3.0);
                ui.label(RichText::new(sub).size(13.0).color(p.text_secondary));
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
        .corner_radius(CornerRadius::same(2))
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
        .corner_radius(CornerRadius::same(2))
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
    let inner_w = (tile_width - 30.0).max(120.0);
    Frame::new()
        .fill(p.card_subtle)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(2))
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

fn control_info(ui: &Ui, p: Palette, resp: &egui::Response, label: &str, enabled: bool, selected: Option<bool>) {
    resp.widget_info(|| match selected {
        Some(on) => egui::WidgetInfo::selected(egui::Role::Button, enabled, on, label),
        None => egui::WidgetInfo::labeled(egui::Role::Button, enabled, label),
    });
    if resp.has_focus() {
        ui.painter().rect_stroke(
            resp.rect.expand(2.0),
            CornerRadius::same(2),
            Stroke::new(2.0, p.text_primary),
            egui::StrokeKind::Outside,
        );
    }
}

pub fn ui_nav_item(
    ui: &mut Ui,
    p: Palette,
    active: bool,
    icon: Icon,
    label: &str,
    hint: &str,
    reduce_motion: bool,
) -> bool {
    let width = ui.available_width();
    let desired = vec2(width, 50.0);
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
        painter.rect_filled(rect, CornerRadius::same(2), fill);

        let progress = if reduce_motion {
            if active { 1.0 } else { 0.0 }
        } else {
            ui.ctx().animate_bool_with_time(resp.id.with("selection"), active, 0.16)
        };
        if progress > 0.0 {
            let bar = egui::Rect::from_min_max(
                pos2(rect.min.x, rect.center().y - progress * 12.0),
                pos2(rect.min.x + 2.0, rect.center().y + progress * 12.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), p.accent_fg);
        }

        painter.text(
            pos2(rect.min.x + 21.0, rect.center().y),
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
            pos2(rect.min.x + 39.0, rect.min.y + 16.5),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(14.0),
            title_color,
        );
        painter.text(
            pos2(rect.min.x + 39.0, rect.min.y + 34.5),
            Align2::LEFT_CENTER,
            hint,
            FontId::proportional(11.5),
            p.text_muted,
        );
    }

    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    control_info(ui, p, &resp, label, true, Some(active));
    resp.clicked()
}


#[test]
fn keyboard_activates_navigation_but_not_disabled_actions() {
    use egui::{Event, Key, RawInput};
    let ctx = Context::default();
    install_lucide_font(&ctx);
    let p = Palette::for_mode(craft_theme::Mode::Dark);
    let mut focus = None;
    let mut activated = false;
    for pass in 0..2 {
        if let Some(id) = focus {
            ctx.memory_mut(|m| m.request_focus(id));
        }
        let input = RawInput {
            events: if pass == 1 {
                vec![Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Default::default(),
                }]
            } else {
                vec![]
            },
            ..Default::default()
        };
        let out = ctx.run_ui(input, |ui| {
            ui.set_width(210.0);
            focus = Some(ui.next_auto_id());
            activated |= ui_nav_item(ui, p, false, Icon::KeyRound, "Passkeys", "Signing", true);
            assert!(!ui_button_enabled(ui, p, BtnKind::Danger, None, "Delete", false, None));
        });
        out.drop_without_applying_deltas();
    }
    assert!(activated);
}
