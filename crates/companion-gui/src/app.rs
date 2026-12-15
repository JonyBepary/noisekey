//! `HubApp`: pure-Rust `craft-libs` desktop Companion Hub implementing `ShellApp`.
//!
//! Native Noise Key UI, including connection states, hardware actions and local preferences.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bip39::Mnemonic;
use companion_core::approval::POLKIT_POLICY_PATH;
use companion_core::ctap2::{PasskeyInventory, PinStatusInfo};
use companion_core::ipc_types::{AuditEntry, DaemonStatus};
use companion_core::keystore::{PairingMetadata, default_pairing_path};
use companion_core::otpauth::parse_otpauth_uri;
use companion_proto::sha256;
use craft_dialogs::{Answer, Dialogs, FileDialog, Filter, Kind};
use craft_host::Wake;
use craft_platform::clipboard::{Clipboard, SystemClipboard};
use craft_theme::variant::Tone;
use craft_ui::runtime::env::{RootEnv, WindowKey};
use craft_ui::runtime::frame::FrameInput;
use craft_ui::runtime::toast::{self, Toast};
use craft_ui::shell::AppShell;
use craft_ui::shell::app::ShellApp;
use craft_ui::shell::embed::CloseDecision;
use egui::{
    Align, Color32, Context, CornerRadius, FontId, Frame, Layout, Margin, RichText, Stroke, TextureHandle,
    TextureOptions, Ui, Vec2, pos2, vec2,
};
use lucide_icons::Icon;
use rand_core::{OsRng, RngCore};
use web_time::Instant;

use crate::backend::{BackendCmd, BackendEvent, BackendHandle, DongleOverview, OathItem};
use crate::qr::{decode_qr_from_image, export_qr_png, render_qr_color_image};
use crate::settings::{HubSettings, PersistedSettings, ThemeModePref};
use crate::ui_kit::{
    BtnKind, ChipTone, Palette, icon_str, install_lucide_font, lucide_font, paint_icon_well,
    paint_status_dot, ui_banner, ui_button, ui_button_enabled, ui_card, ui_danger_card, ui_divider,
    ui_field, ui_icon_btn, ui_metric_tile, ui_nav_item, ui_page_header, ui_pill, ui_progress_bar,
    ui_row_box, ui_segmented, ui_text_area, ui_text_input,
};

const PAIRING_WINDOW: Duration = Duration::from_secs(300);

// The device saves digits and algorithm, but not the period. This UI always
// requests 30-second codes; silently accepting 60-second URIs gives bad codes.
fn parse_hub_account(uri: &str) -> anyhow::Result<companion_core::otpauth::OtpAuthAccount> {
    let acc = parse_otpauth_uri(uri)?;
    anyhow::ensure!(acc.period == 30, "The Hub supports only 30-second accounts");
    companion_core::otpauth::check_enrollment(&acc.name, &acc.secret, acc.digits)?;
    Ok(acc)
}

const SIDEBAR_WIDTH: f32 = 228.0;
const TOPBAR_HEIGHT: f32 = 58.0;
const CONTENT_MAX_WIDTH: f32 = 980.0;
const OFFLINE_TIP: &str = "Connect your security key and choose Reconnect.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview = 0,
    Authenticator = 1,
    Passkeys = 2,
    Pairing = 3,
    Recovery = 4,
    Security = 5,
}

impl Tab {
    const ALL: [Tab; 6] = [
        Tab::Overview,
        Tab::Authenticator,
        Tab::Passkeys,
        Tab::Pairing,
        Tab::Recovery,
        Tab::Security,
    ];

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Tab::Authenticator,
            2 => Tab::Passkeys,
            3 => Tab::Pairing,
            4 => Tab::Recovery,
            5 => Tab::Security,
            _ => Tab::Overview,
        }
    }

    fn icon(self) -> Icon {
        match self {
            Tab::Overview => Icon::LayoutDashboard,
            Tab::Authenticator => Icon::Clock,
            Tab::Passkeys => Icon::KeyRound,
            Tab::Pairing => Icon::QrCode,
            Tab::Recovery => Icon::HardDrive,
            Tab::Security => Icon::ShieldCheck,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Authenticator => "Authenticator",
            Tab::Passkeys => "Passkeys",
            Tab::Pairing => "Pairing",
            Tab::Recovery => "Recovery",
            Tab::Security => "Security",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Tab::Overview => "Check your connection and review recent approvals.",
            Tab::Authenticator => "Get a one-time code or add an account to your key.",
            Tab::Passkeys => "Inspect saved passkeys and test post-quantum signing.",
            Tab::Pairing => "Connect this computer or pair another device.",
            Tab::Recovery => "Manage encrypted backups and your recovery phrase.",
            Tab::Security => "Control verification, appearance and clipboard privacy.",
        }
    }

    fn short_hint(self) -> &'static str {
        match self {
            Tab::Overview => "Device health",
            Tab::Authenticator => "One-time codes",
            Tab::Passkeys => "Credentials & signing",
            Tab::Pairing => "USB & Bluetooth",
            Tab::Recovery => "Backups & seed",
            Tab::Security => "PIN & preferences",
        }
    }
}

#[derive(Debug, Clone)]
enum DialogAction {
    ImportOtpQrImage,
    ExportTier2Backup,
    ImportTier2Backup,
    ExportSpake2QrPng { uri: String },
}

struct CaptureShot {
    filename: &'static str,
    tab: Tab,
    theme: ThemeModePref,
}

const CAPTURE_SHOTS: &[CaptureShot] = &[
    CaptureShot { filename: "01-overview-dark.png", tab: Tab::Overview, theme: ThemeModePref::Dark },
    CaptureShot { filename: "02-overview-light.png", tab: Tab::Overview, theme: ThemeModePref::Light },
    CaptureShot { filename: "03-authenticator.png", tab: Tab::Authenticator, theme: ThemeModePref::Dark },
    CaptureShot { filename: "04-passkeys-pq.png", tab: Tab::Passkeys, theme: ThemeModePref::Dark },
    CaptureShot { filename: "05-pairing-qr.png", tab: Tab::Pairing, theme: ThemeModePref::Dark },
    CaptureShot { filename: "06-recovery-backup.png", tab: Tab::Recovery, theme: ThemeModePref::Dark },
    CaptureShot { filename: "07-security-settings.png", tab: Tab::Security, theme: ThemeModePref::Dark },
];

struct ScreenshotRun {
    dir: PathBuf,
    started_at: Instant,
    index: usize,
    settle_frames: u8,
    in_flight: bool,
    pending_img: Arc<Mutex<Option<Arc<egui::ColorImage>>>>,
}

pub struct HubApp {
    ctx: Context,
    backend: BackendHandle,
    settings: PersistedSettings,
    prefs: HubSettings,
    root_env: RootEnv,
    dialogs: Dialogs<DialogAction>,
    clipboard: Clipboard,
    clipboard_clear_at: Option<Instant>,

    active_tab: Tab,
    page_entered: Instant,
    syncing: bool,

    // Live state from opensk-bled + local non-secret pairing metadata
    status: Option<DaemonStatus>,
    dongle: Option<DongleOverview>,
    pin_info: Option<PinStatusInfo>,
    audit: Vec<AuditEntry>,
    overview_warning: Option<String>,
    local_peer_fp: Option<String>,

    // Authenticator (OATH)
    oath_accounts: Vec<OathItem>,
    otpauth_uri_input: String,
    otpauth_uri_visible: bool,
    oath_load_error: Option<String>,
    manual_oath_name: String,
    manual_oath_secret: String,
    manual_oath_secret_visible: bool,
    manual_oath_sha256: bool,

    // Passkeys & PQ (-48)
    passkey_pin_input: String,
    passkey_pin_visible: bool,
    passkey_inventory: Option<PasskeyInventory>,
    pq_rp_input: String,
    pq_last_result: Option<(String, bool)>,

    // Pairing & SPAKE2+ QR
    spake2_code: Option<String>,
    spake2_uri: Option<String>,
    spake2_armed_at: Option<Instant>,
    spake2_qr_tex: Option<TextureHandle>,

    // Recovery & Backup
    generated_mnemonic: String,
    generated_entropy_source: Option<&'static str>,
    restore_mnemonic_input: String,
    confirm_restore_seed: bool,

    // Security (PIN / alwaysUv)
    pin_old_input: String,
    pin_old_visible: bool,
    pin_new_input: String,
    pin_new_visible: bool,
    pin_confirm_input: String,
    pin_confirm_visible: bool,
    uv_pin_input: String,
    uv_pin_visible: bool,

    pending_change: Option<(String, BackendCmd)>,
    quit_requested: bool,
    capture: Option<ScreenshotRun>,
}

fn format_totp_display(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[0..3], &code[3..6])
    } else if code.len() == 8 {
        format!("{} {}", &code[0..4], &code[4..8])
    } else {
        code.to_string()
    }
}

fn load_local_peer_fingerprint() -> Option<String> {
    let path = default_pairing_path().ok()?;
    let txt = std::fs::read_to_string(path).ok()?;
    let meta: PairingMetadata = serde_json::from_str(&txt).ok()?;
    let pub_bytes = hex::decode(&meta.host_static_pub_hex).ok()?;
    let h = sha256(&pub_bytes);
    Some(format!(
        "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
    ))
}

impl HubApp {
    pub fn open_with_capture(ctx: &Context, screenshot_dir: Option<PathBuf>) -> Self {
        install_lucide_font(ctx);

        let settings = PersistedSettings::open();
        let prefs = settings.get();
        let mut root_env = RootEnv::default();
        root_env.mode = prefs.theme_mode.to_mode_choice();

        let wake_ctx = ctx.clone();
        let dialogs = Dialogs::new(Wake::new(move || wake_ctx.request_repaint()));
        let clipboard = Clipboard::new(SystemClipboard::new());

        let backend = BackendHandle::spawn(ctx.clone());
        backend.send(BackendCmd::RefreshOverview);

        let capture = screenshot_dir.map(|dir| {
            let _ = std::fs::create_dir_all(&dir);
            ScreenshotRun {
                dir,
                started_at: Instant::now(),
                index: 0,
                settle_frames: 0,
                in_flight: false,
                pending_img: Arc::new(Mutex::new(None)),
            }
        });

        Self {
            ctx: ctx.clone(),
            backend,
            settings,
            active_tab: Tab::from_u8(prefs.active_tab),
            prefs,
            root_env,
            dialogs,
            clipboard,
            clipboard_clear_at: None,
            page_entered: Instant::now(),
            syncing: true,
            status: None,
            dongle: None,
            pin_info: None,
            audit: Vec::new(),
            overview_warning: None,
            local_peer_fp: load_local_peer_fingerprint(),
            oath_accounts: Vec::new(),
            otpauth_uri_input: String::new(),
            otpauth_uri_visible: false,
            oath_load_error: None,
            manual_oath_name: String::new(),
            manual_oath_secret: String::new(),
            manual_oath_secret_visible: false,
            manual_oath_sha256: false,
            passkey_pin_input: String::new(),
            passkey_pin_visible: false,
            passkey_inventory: None,
            pq_rp_input: "opensk-pq.example".into(),
            pq_last_result: None,
            spake2_code: None,
            spake2_uri: None,
            spake2_armed_at: None,
            spake2_qr_tex: None,
            generated_mnemonic: String::new(),
            generated_entropy_source: None,
            restore_mnemonic_input: String::new(),
            confirm_restore_seed: false,
            pin_old_input: String::new(),
            pin_old_visible: false,
            pin_new_input: String::new(),
            pin_new_visible: false,
            pin_confirm_input: String::new(),
            pin_confirm_visible: false,
            uv_pin_input: String::new(),
            uv_pin_visible: false,
            pending_change: None,
            quit_requested: false,
            capture,
        }
    }

    fn step_screenshot_capture(&mut self, ctx: &Context) {
        let overview_ready = self.dongle.is_some() || self.overview_warning.is_some();
        let Some(run) = self.capture.as_mut() else {
            return;
        };

        if !overview_ready && run.started_at.elapsed() < Duration::from_millis(8000) {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }

        if run.in_flight {
            let taken = run.pending_img.lock().ok().and_then(|mut g| g.take());
            if let Some(img) = taken {
                let shot = &CAPTURE_SHOTS[run.index];
                let out_path = run.dir.join(shot.filename);
                let mut rgba = Vec::with_capacity(img.pixels.len() * 4);
                for px in &img.pixels {
                    rgba.extend_from_slice(&px.to_array());
                }
                let mut png_bytes = Vec::new();
                if craft_png::write_8bit(
                    &mut png_bytes,
                    img.size[0] as u32,
                    img.size[1] as u32,
                    craft_png::Layout::Rgba,
                    &rgba,
                )
                .is_ok()
                {
                    let _ = std::fs::write(&out_path, &png_bytes);
                    println!(
                        "Saved screenshot {} ({}x{}, {} bytes)",
                        out_path.display(),
                        img.size[0],
                        img.size[1],
                        png_bytes.len()
                    );
                }
                run.in_flight = false;
                run.index += 1;
                run.settle_frames = 0;
            } else {
                ctx.request_repaint_after(Duration::from_millis(50));
                return;
            }
        }

        if run.index >= CAPTURE_SHOTS.len() {
            self.capture = None;
            self.quit_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let shot = &CAPTURE_SHOTS[run.index];
        self.active_tab = shot.tab;
        self.root_env.mode = shot.theme.to_mode_choice();

        if run.settle_frames < 6 {
            run.settle_frames += 1;
            ctx.request_repaint();
            return;
        }

        let slot = Arc::clone(&run.pending_img);
        let wake_ctx = ctx.clone();
        let cb = egui::ScreenshotCallback::new(move |img| {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(img);
            }
            wake_ctx.request_repaint();
        });
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(cb));
        run.in_flight = true;
        ctx.request_repaint();
    }

    fn post_toast(&self, is_error: bool, message: impl Into<String>) {
        let tone = if is_error { Tone::Bad } else { Tone::Good };
        toast::post(
            &self.ctx,
            &WindowKey::main(),
            Toast::new(message.into()).tone(tone),
        );
    }

    fn copy_plain(&mut self, text: &str, label: &str) {
        match self.clipboard.write_text(text) {
            Ok(_) => {
                self.clipboard_clear_at = None;
                self.post_toast(false, format!("Copied {label}"));
            }
            Err(e) => self.post_toast(true, format!("Clipboard write failed: {e}")),
        }
    }

    fn copy_sensitive(&mut self, text: &str, label: &str) {
        match self.clipboard.write_text(text) {
            Ok(_) => {
                let secs = self.prefs.clipboard_clear_secs.max(5);
                self.clipboard_clear_at = Some(Instant::now() + Duration::from_secs(secs));
                self.post_toast(false, format!("Copied {label} (auto-clears in {secs}s)"));
            }
            Err(e) => self.post_toast(true, format!("Clipboard write failed: {e}")),
        }
    }

    fn clear_pairing(&mut self) {
        self.spake2_armed_at = None;
        self.spake2_code = None;
        self.spake2_uri = None;
        self.spake2_qr_tex = None;
    }

    fn clear_device_state(&mut self) {
        self.clear_pairing();
        self.dongle = None;
        self.pin_info = None;
        self.oath_accounts.clear();
        self.oath_load_error = None;
        self.passkey_inventory = None;
        self.pq_last_result = None;
        self.confirm_restore_seed = false;
        self.pending_change = None;
        self.pin_old_input.clear();
        self.pin_new_input.clear();
        self.pin_confirm_input.clear();
        self.uv_pin_input.clear();
        self.passkey_pin_input.clear();
    }

    fn drain_backend_events(&mut self) {
        for ev in self.backend.poll() {
            match ev {
                BackendEvent::OverviewFailed(reason) => {
                    self.clear_device_state();
                    self.status = None;
                    self.audit.clear();
                    self.overview_warning = Some(reason);
                }
                BackendEvent::OverviewLoaded {
                    status,
                    dongle,
                    pin,
                    audit,
                    warning,
                } => {
                    let came_online = dongle.is_some();
                    if !came_online || self.dongle.as_ref().map(|d| d.did) != dongle.as_ref().map(|d| d.did) {
                        self.clear_device_state();
                    }
                    self.status = Some(status);
                    self.dongle = dongle;
                    self.pin_info = pin;
                    self.audit = audit;
                    self.overview_warning = warning;
                    self.local_peer_fp = load_local_peer_fingerprint();
                    if came_online {
                        self.backend.send(BackendCmd::RefreshOathList);
                    }
                }
                BackendEvent::OathListFailed(reason) => {
                    self.oath_accounts.clear();
                    self.oath_load_error = Some(format!("Accounts unavailable: {reason}. Try Refresh."));
                }
                BackendEvent::OathListLoaded(items) => {
                    if self.dongle.is_none() {
                        continue;
                    }
                    self.oath_load_error = None;
                    self.oath_accounts = items;
                }
                BackendEvent::OathCodeReady { name, code, step } => {
                    if let Some(acc) = self.oath_accounts.iter_mut().find(|a| a.name == name) {
                        acc.code = Some(code);
                        acc.computed_step = step;
                    }
                }
                BackendEvent::PasskeysLoaded(inv) => {
                    self.passkey_inventory = Some(inv);
                }
                BackendEvent::PqTestFinished { message, verified } => {
                    self.pq_last_result = Some((message, verified));
                }
                BackendEvent::Spake2Armed { code, uri } => {
                    self.clear_pairing();
                    if self.dongle.is_none() {
                        continue;
                    }
                    self.spake2_code = Some(code);
                    self.spake2_armed_at = Some(Instant::now());
                    match render_qr_color_image(&uri) {
                        Ok(img) => {
                            let tex = self.ctx.load_texture(
                                "spake2_qr",
                                img,
                                TextureOptions::NEAREST,
                            );
                            self.spake2_qr_tex = Some(tex);
                        }
                        Err(e) => self.post_toast(true, format!("QR render failed: {e:#}")),
                    }
                    self.spake2_uri = Some(uri);
                }
                BackendEvent::Toast { is_error, message } => {
                    self.post_toast(is_error, message);
                }
                BackendEvent::Busy(b) => {
                    self.syncing = b;
                }
            }
        }
    }

    fn drain_dialog_answers(&mut self) {
        for (action, answer) in self.dialogs.take_answers() {
            match (action, answer) {
                (DialogAction::ImportOtpQrImage, Answer::Paths(paths)) => {
                    if let Some(path) = paths.into_iter().next() {
                        match decode_qr_from_image(&path) {
                            Ok(uri) => {
                                match parse_hub_account(&uri) {
                                    Ok(acc) => {
                                        self.otpauth_uri_visible = false;
                                        self.otpauth_uri_input = uri;
                                        self.post_toast(false, format!("Read {}. Review it, then select Enroll.", acc.name));
                                    }
                                    Err(e) => self.post_toast(true, format!("Cannot import QR: {e:#}")),
                                }
                            }
                            Err(e) => self.post_toast(true, format!("{e:#}")),
                        }
                    }
                }
                (DialogAction::ExportTier2Backup, Answer::Saved { path, .. }) => {
                    self.backend.send(BackendCmd::ExportBackupToPath { path });
                }
                (DialogAction::ImportTier2Backup, Answer::Paths(paths)) => {
                    if let Some(path) = paths.into_iter().next() {
                        self.pending_change = Some((
                            format!("Restore {} to this key? This can replace data already on it.", path.display()),
                            BackendCmd::ImportBackupFromPath { path },
                        ));
                    }
                }
                (DialogAction::ExportSpake2QrPng { uri }, Answer::Saved { path, .. }) => {
                    if self.spake2_uri.as_deref() != Some(uri.as_str())
                        || !self.spake2_armed_at.is_some_and(|t| t.elapsed() < PAIRING_WINDOW)
                    {
                        self.post_toast(true, "Pairing code expired or replaced. Generate a new code.");
                        continue;
                    }
                    match export_qr_png(&uri, &path) {
                        Ok(()) => self.post_toast(
                            false,
                            format!("Saved SPAKE2+ QR PNG (mode 0600) to {}", path.display()),
                        ),
                        Err(e) => self.post_toast(true, format!("QR PNG export failed: {e:#}")),
                    }
                }
                (_, Answer::Unavailable(msg)) => {
                    self.post_toast(true, format!("Native file dialog unavailable: {msg}"));
                }
                _ => {}
            }
        }
    }

    fn render_topbar(&mut self, ui: &mut Ui, p: Palette) {
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;

            crate::brand::mark(ui, p);
            ui.label(
                RichText::new(crate::TITLE)
                    .size(19.0)
                    .color(p.text_primary),
            );
            if let Some(d) = &self.dongle {
                ui_pill(
                    ui,
                    p,
                    ChipTone::Accent,
                    Some(Icon::Cpu),
                    &format!("nRF52840 v{}.{}", d.fw_major, d.fw_minor),
                );
            } else {
                if self.syncing {
                    ui_pill(ui, p, ChipTone::Info, Some(Icon::RefreshCw), "Checking key");
                } else {
                    ui_pill(ui, p, ChipTone::Warn, Some(Icon::ShieldOff), "Key unavailable");
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if ui_button(ui, p, BtnKind::Ghost, Some(Icon::LogOut), "Quit") {
                    self.settings.flush();
                    if !craft_quit::quit() {
                        self.quit_requested = true;
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                let refresh_lbl = if self.syncing {
                    "Working…"
                } else if self.dongle.is_some() {
                    "Refresh"
                } else {
                    "Reconnect"
                };
                if ui_button_enabled(ui, p, BtnKind::Secondary, Some(Icon::RefreshCw), refresh_lbl, !self.syncing, None) {
                    self.backend.send(BackendCmd::RefreshOverview);
                }
                if let Some(clear_at) = self.clipboard_clear_at {
                    let left = clear_at
                        .saturating_duration_since(Instant::now())
                        .as_secs();
                    ui_pill(
                        ui,
                        p,
                        ChipTone::Info,
                        Some(Icon::Timer),
                        &format!("Clipboard clears in {left}s"),
                    );
                }
            });
        });
    }

    fn select_tab(&mut self, tab: Tab) {
        if self.active_tab != tab {
            self.page_entered = Instant::now();
            self.active_tab = tab;
            self.prefs.active_tab = tab as u8;
            self.settings.update(|s| s.active_tab = tab as u8);
        }
    }

    fn render_sidebar(&mut self, ui: &mut Ui, p: Palette) {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("WORKSPACE")
                        .font(FontId::monospace(10.5))
                        .extra_letter_spacing(1.0)
                        .color(p.text_muted),
                );
            });
            ui.add_space(4.0);

            for tab in Tab::ALL {
                let active = self.active_tab == tab;
                if ui_nav_item(ui, p, active, tab.icon(), tab.label(), tab.short_hint(), self.prefs.reduce_motion) {
                    self.select_tab(tab);
                }
            }
        });

        // Bottom-pinned compact hardware status card (carries passive sync indicator instead of topbar!)
        if ui.available_height() < 72.0 { return; }
        let push = (ui.available_height() - 74.0).max(4.0);
        ui.add_space(push);
        Frame::new()
            .fill(p.card_subtle)
            .stroke(Stroke::new(1.0, p.border_subtle))
            .corner_radius(CornerRadius::ZERO)
            .inner_margin(Margin::symmetric(12, 11))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let (dot, bt_icon, title, detail) = match (&self.status, &self.dongle) {
                    (Some(st), Some(d)) => (
                        if st.ble_connected { p.good } else { p.info },
                        if st.ble_connected {
                            Icon::BluetoothConnected
                        } else {
                            Icon::Bluetooth
                        },
                        if st.ble_connected {
                            "BLE Connected"
                        } else {
                            "BLE Idle (Ready)"
                        },
                        format!("DID {} • {}/4 peers", hex::encode(d.did), d.paired_peers),
                    ),
                    (Some(_), None) => (
                        p.warn,
                        Icon::Radio,
                        if self.syncing {
                            "Scanning BLE..."
                        } else {
                            "Waiting for Key"
                        },
                        "Key status unavailable".to_string(),
                    ),
                    (None, _) if self.syncing => (
                        p.info, Icon::RefreshCw, "Checking service", "Contacting daemon".into(),
                    ),
                    (None, _) => (
                        p.warn,
                        Icon::ShieldAlert,
                        "Service unavailable",
                        "Check opensk-bled".to_string(),
                    ),
                };

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    paint_icon_well(ui, bt_icon, dot, dot.gamma_multiply(0.16), 30.0, 15.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            paint_status_dot(ui, dot, 3.5);
                            ui.label(
                                RichText::new(title)
                                    .size(12.0)
                                    .strong()
                                    .color(p.text_primary),
                            );
                        });
                        ui.label(
                            RichText::new(detail)
                                .size(10.5)
                                .monospace()
                                .color(p.text_muted),
                        );
                    });
                });
            });
    }

    fn render_workspace(&mut self, ui: &mut Ui) {
        let p = Palette::for_mode(self.root_env.appearance(ui.ctx()).mode);
        let full = ui.available_rect_before_wrap();

        let topbar_rect =
            egui::Rect::from_min_max(full.min, pos2(full.max.x, full.min.y + TOPBAR_HEIGHT));
        let body_top = topbar_rect.max.y;
        let sidebar_w = if full.width() < 860.0 { 212.0 } else { SIDEBAR_WIDTH };
        let sidebar_rect = egui::Rect::from_min_max(
            pos2(full.min.x, body_top),
            pos2(full.min.x + sidebar_w, full.max.y),
        );
        let content_rect =
            egui::Rect::from_min_max(pos2(sidebar_rect.max.x, body_top), full.max);

        let painter = ui.painter();
        painter.rect_filled(topbar_rect, CornerRadius::ZERO, p.topbar);
        painter.rect_filled(sidebar_rect, CornerRadius::ZERO, p.sidebar);
        painter.rect_filled(content_rect, CornerRadius::ZERO, p.canvas);
        painter.line_segment(
            [pos2(full.min.x, body_top), pos2(full.max.x, body_top)],
            Stroke::new(1.0, p.border),
        );
        painter.line_segment(
            [
                pos2(sidebar_rect.max.x, body_top),
                pos2(sidebar_rect.max.x, full.max.y),
            ],
            Stroke::new(1.0, p.border),
        );

        let topbar_inner = topbar_rect.shrink2(vec2(16.0, 6.0));
        ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt("opensk_hub_topbar")
                .max_rect(topbar_inner),
            |ui| {
                ui.set_clip_rect(topbar_rect);
                self.render_topbar(ui, p);
            },
        );

        let sidebar_inner = sidebar_rect.shrink2(vec2(12.0, 14.0));
        ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt("opensk_hub_sidebar")
                .max_rect(sidebar_inner),
            |ui| {
                ui.set_clip_rect(sidebar_rect);
                self.render_sidebar(ui, p);
            },
        );

        ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt(("opensk_hub_content", self.active_tab as u8))
                .max_rect(content_rect),
            |ui| {
                ui.set_clip_rect(content_rect);
                egui::ScrollArea::vertical()
                    .id_salt(("hub_content_scroll", self.active_tab as u8))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let inset = if ui.available_width() < 700.0 { 14 } else { 28 };
                        let extra = ((ui.available_width() - CONTENT_MAX_WIDTH) * 0.5 - inset as f32).max(0.0);
                        let body = ui.available_rect_before_wrap().shrink2(vec2(extra, 0.0));
                        ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                            Frame::new()
                                .inner_margin(Margin::symmetric(inset, 22))
                                .show(ui, |ui| {
                                    let max_w = ui.available_width().min(CONTENT_MAX_WIDTH);
                                    ui.set_max_width(max_w);
                                    ui.spacing_mut().item_spacing = vec2(10.0, 10.0);

                                    let progress = if self.prefs.reduce_motion || self.capture.is_some()
                                        || self.active_tab != Tab::Overview {
                                        1.0
                                    } else {
                                        (self.page_entered.elapsed().as_secs_f32() / 0.24).min(1.0)
                                    };
                                    if progress < 1.0 {
                                        ui.ctx().request_repaint();
                                    }
                                    ui_page_header(
                                        ui,
                                        p,
                                        self.active_tab.label(),
                                        self.active_tab.subtitle(),
                                        progress,
                                        self.active_tab.icon(),
                                    );

                                    match self.active_tab {
                                        Tab::Overview => self.ui_overview(ui, p),
                                        Tab::Authenticator => self.ui_authenticator(ui, p),
                                        Tab::Passkeys => self.ui_passkeys(ui, p),
                                        Tab::Pairing => self.ui_pairing(ui, p),
                                        Tab::Recovery => self.ui_recovery(ui, p),
                                        Tab::Security => self.ui_security(ui, p),
                                    }

                                    ui.add_space(20.0);
                                });
                        });
                    });
            },
        );
    }

    // An additional UI guard, never a substitute for the daemon's approval.
    fn confirm_change(&mut self, ctx: &Context) {
        let Some((message, _)) = self.pending_change.as_ref() else { return };
        let p = Palette::for_mode(self.root_env.appearance(ctx).mode);
        let mut cancel = false;
        let mut apply = false;
        let response = egui::Modal::new(egui::Id::unique("confirm_device_change"))
            .frame(Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(2).inner_margin(24.0))
            .show(ctx, |ui| {
                ui.set_width(370.0);
                ui.heading(RichText::new("Confirm change").color(p.text_primary));
                ui.add_space(8.0);
                ui.label(RichText::new(message).size(14.0).color(p.text_secondary));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    cancel = ui_button(ui, p, BtnKind::Secondary, None, "Cancel");
                    apply = ui_button_enabled(ui, p, BtnKind::Danger, None, "Confirm change",
                        self.dongle.is_some() && !self.syncing, Some("Wait for a connected key."));
                });
            });
        if cancel || response.should_close() {
            self.pending_change = None;
        } else if apply && let Some((_, cmd)) = self.pending_change.take() {
            if matches!(&cmd, BackendCmd::DeletePasskey { .. } | BackendCmd::ImportBackupFromPath { .. }) {
                self.passkey_inventory = None;
            }
            self.backend.send(cmd);
        }
    }

    fn ui_overview(&mut self, ui: &mut Ui, p: Palette) {
        if self.dongle.is_none() {
            let no_service = self.status.is_none();
            let (icon, title, tip) = if self.syncing {
                (Icon::RefreshCw, "Checking your connection", "Waiting for the desktop service and security key.")
            } else if no_service {
                (Icon::Monitor, "Connect to the desktop service",
                    "Start opensk-ble-bridge.service and choose Reconnect. For a new key, pair this computer over USB.")
            } else {
                (Icon::Bluetooth, "Bring your key nearby",
                    "Check that Bluetooth is on and the key has power, then choose Reconnect.")
            };
            ui_card(ui, p, icon, title, Some(tip), |ui| {
                if !self.syncing {
                    ui.horizontal_wrapped(|ui| {
                        if ui_button(ui, p, BtnKind::Primary, Some(Icon::RefreshCw), "Reconnect") {
                            self.backend.send(BackendCmd::RefreshOverview);
                        }
                        if ui_button(ui, p, BtnKind::Secondary, Some(Icon::Usb), "Open pairing") {
                            self.select_tab(Tab::Pairing);
                        }
                    });
                    if let Some(reason) = &self.overview_warning {
                        let visuals = ui.visuals_mut();
                        visuals.widgets.inactive.fg_stroke.color = p.text_secondary;
                        visuals.widgets.hovered.fg_stroke.color = p.accent_fg;
                        ui.collapsing(RichText::new("Connection details").color(p.text_secondary), |ui| {
                            ui.label(RichText::new(reason).color(p.text_secondary));
                        });
                    }
                }
            });
            ui.add_space(6.0);
        }

        let polkit_ok = std::path::Path::new(POLKIT_POLICY_PATH).exists();
        if !polkit_ok {
            let install_cmd = "bash ./deploy/install-linux.sh";
            if ui_banner(
                ui,
                p,
                ChipTone::Warn,
                Icon::ShieldAlert,
                "Approval policy not found. Review the installer before running it from the project folder.",
                Some(install_cmd),
                Some((Icon::Copy, "Copy command")),
            ) {
                self.copy_plain(install_cmd, "Polkit install command");
            }
            ui.add_space(12.0);
        }

        if self.status.is_none() {
            return;
        }

        // Metrics are snapshots from the most recent refresh.
        ui_card(
            ui,
            p,
            Icon::Activity,
            "Desktop service",
            Some("Connection details at the last refresh"),
            |ui| {
                if let Some(st) = &self.status {
                    let tile_w = ((ui.available_width() - 12.0) * 0.5).max(160.0);
                    egui::Grid::new("overview_daemon_grid")
                        .num_columns(2)
                        .spacing(vec2(12.0, 10.0))
                        .min_col_width(tile_w)
                        .max_col_width(tile_w)
                        .show(ui, |ui| {
                            ui_metric_tile(
                                ui,
                                p,
                                tile_w,
                                if st.ble_connected {
                                    Icon::BluetoothConnected
                                } else {
                                    Icon::Bluetooth
                                },
                                if st.ble_connected {
                                    ChipTone::Good
                                } else {
                                    ChipTone::Info
                                },
                                "BLE TRANSPORT",
                                if st.ble_connected {
                                    "Active Connection"
                                } else {
                                    "Idle (Slot Free)"
                                },
                            );
                            ui_metric_tile(
                                ui,
                                p,
                                tile_w,
                                Icon::Usb,
                                if st.uhid_active {
                                    ChipTone::Good
                                } else {
                                    ChipTone::Warn
                                },
                                "VIRTUAL FIDO2",
                                if st.uhid_active {
                                    "/dev/uhid Active"
                                } else {
                                    "/dev/uhid Inactive"
                                },
                            );
                            ui.end_row();

                            ui_metric_tile(
                                ui,
                                p,
                                tile_w,
                                Icon::KeyRound,
                                ChipTone::Good,
                                "SECRET KEYSTORE",
                                &st.secret_storage,
                            );
                            ui_metric_tile(
                                ui,
                                p,
                                tile_w,
                                if polkit_ok {
                                    Icon::ShieldCheck
                                } else {
                                    Icon::ShieldAlert
                                },
                                if polkit_ok {
                                    ChipTone::Good
                                } else {
                                    ChipTone::Warn
                                },
                                "IDLE RELEASE • OS AUTH",
                                &format!(
                                    "{}s • {}",
                                    st.idle_release_secs,
                                    if polkit_ok { "Policy present" } else { "No policy" }
                                ),
                            );
                            ui.end_row();
                        });
                } else {
                    ui_banner(
                        ui,
                        p,
                        ChipTone::Bad,
                        Icon::ShieldAlert,
                        "opensk-bled is disconnected. Start opensk-ble-bridge.service and choose Reconnect.",
                        None,
                        None,
                    );
                }
            },
        );

        ui.add_space(14.0);

        // Card 2: Hardware Telemetry + Copyable Fields + Capability Pills
        let mut copy_item: Option<(String, &'static str)> = None;
        ui_card(
            ui,
            p,
            Icon::Cpu,
            "Hardware details",
            Some("Firmware identity, cryptographic capabilities, and CTAP 2.1 PIN state"),
            |ui| {
                if let Some(d) = &self.dongle {
                    let did_hex = hex::encode(d.did);
                    egui::Grid::new("overview_hw_kv_grid")
                        .num_columns(2)
                        .spacing(vec2(28.0, 8.0))
                        .show(ui, |ui| {
                            let kv = |ui: &mut Ui,
                                      k: &str,
                                      v: &str,
                                      copy_lbl: Option<&'static str>,
                                      copy_out: &mut Option<(String, &'static str)>| {
                                ui.label(RichText::new(k).size(12.5).color(p.text_muted));
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(v)
                                            .size(13.0)
                                            .monospace()
                                            .color(p.text_primary),
                                    );
                                    if let Some(lbl) = copy_lbl
                                        && ui_icon_btn(ui, p, Icon::Copy, &format!("Copy {lbl}"))
                                    {
                                        *copy_out = Some((v.to_string(), lbl));
                                    }
                                });
                                ui.end_row();
                            };

                            kv(
                                ui,
                                "Firmware",
                                &format!("v{}.{}", d.fw_major, d.fw_minor),
                                None,
                                &mut copy_item,
                            );
                            kv(
                                ui,
                                "BLE Address",
                                &d.ble_addr,
                                Some("BLE address"),
                                &mut copy_item,
                            );
                            kv(
                                ui,
                                "Device ID (DID)",
                                &did_hex,
                                Some("Device ID"),
                                &mut copy_item,
                            );
                            kv(
                                ui,
                                "Paired Peers",
                                &format!("{} / 4 slots", d.paired_peers),
                                None,
                                &mut copy_item,
                            );
                            if let Some(pin) = &self.pin_info {
                                let pin_text = format!(
                                    "{} (retries: {} / 8, min length: {})",
                                    if pin.pin_set { "Set" } else { "Not set" },
                                    pin.pin_retries
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "n/a".into()),
                                    pin.min_pin_length.unwrap_or(4),
                                );
                                kv(ui, "FIDO2 PIN", &pin_text, None, &mut copy_item);
                            }
                            kv(
                                ui,
                                "CTAP2 GetInfo",
                                &format!("{} bytes", d.ctap_info_len),
                                None,
                                &mut copy_item,
                            );
                        });

                    ui.add_space(12.0);
                    ui_divider(ui, p);
                    ui.add_space(12.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                        ui_pill(
                            ui,
                            p,
                            if d.pq_mldsa44 {
                                ChipTone::Purple
                            } else {
                                ChipTone::Neutral
                            },
                            Some(Icon::Sparkles),
                            if d.pq_mldsa44 {
                                "ML-DSA-44 (-48)"
                            } else {
                                "No PQ"
                            },
                        );
                        ui_pill(
                            ui,
                            p,
                            ChipTone::Info,
                            Some(Icon::Bluetooth),
                            if d.spake2 { "SPAKE2+ BLE" } else { "No SPAKE2+" },
                        );
                        ui_pill(
                            ui,
                            p,
                            if d.has_seed {
                                ChipTone::Good
                            } else {
                                ChipTone::Warn
                            },
                            Some(Icon::Key),
                            if d.has_seed {
                                "BIP39 Seed Provisioned"
                            } else {
                                "No BIP39 Seed"
                            },
                        );
                        ui_pill(
                            ui,
                            p,
                            if d.always_uv {
                                ChipTone::Accent
                            } else {
                                ChipTone::Neutral
                            },
                            Some(Icon::Fingerprint),
                            if d.always_uv {
                                "alwaysUv: ON"
                            } else {
                                "alwaysUv: OFF"
                            },
                        );
                    });
                } else {
                    ui.label(
                        RichText::new(
                            "Power on or bring your paired nRF52840 Pro Micro into BLE range, then choose Reconnect.",
                        )
                        .size(13.0)
                        .color(p.text_muted),
                    );
                }
            },
        );
        if let Some((val, lbl)) = copy_item {
            self.copy_plain(&val, lbl);
        }

        ui.add_space(14.0);

        // Card 3: Audit Log
        ui_card(
            ui,
            p,
            Icon::History,
            "Recent approvals",
            Some("Up to 15 privileged requests, newest first"),
            |ui| {
                if self.audit.is_empty() {
                    ui_row_box(ui, p, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(icon_str(Icon::CircleCheck))
                                    .font(lucide_font(14.0))
                                    .color(p.text_muted),
                            );
                            ui.label(
                                RichText::new("No activity to display.")
                                    .size(12.5)
                                    .color(p.text_muted),
                            );
                        });
                    });
                } else {
                    for entry in self.audit.iter().rev().take(15) {
                        ui_row_box(ui, p, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui_pill(
                                    ui,
                                    p,
                                    if entry.approved {
                                        ChipTone::Good
                                    } else {
                                        ChipTone::Bad
                                    },
                                    Some(if entry.approved {
                                        Icon::Check
                                    } else {
                                        Icon::TriangleAlert
                                    }),
                                    if entry.approved { "APPROVED" } else { "DENIED" },
                                );
                                ui.label(
                                    RichText::new(&entry.op)
                                        .size(13.0)
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "pid {} • {} • {}",
                                        entry.peer_pid, entry.detail, entry.peer_exe
                                    ))
                                    .size(11.5)
                                    .monospace()
                                    .color(p.text_muted),
                                );
                            });
                        });
                        ui.add_space(6.0);
                    }
                }
            },
        );
    }

    fn ui_authenticator(&mut self, ui: &mut Ui, p: Palette) {
        let hw_online = self.dongle.is_some();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let step = now_secs / 30;
        let rem = 30 - (now_secs % 30);
        let frac = rem as f32 / 30.0;
        let bar_color = if rem <= 4 {
            p.bad
        } else if rem <= 8 {
            p.warn
        } else {
            p.accent_fg
        };

        // Card 1: Enrolled Accounts & Live 30s Window
        ui_card(
            ui,
            p,
            Icon::Smartphone,
            "One-time codes",
            Some("Codes are generated on the key and expire every 30 seconds."),
            |ui| {
                if !self.oath_accounts.is_empty() {
                    ui.label(RichText::new(format!("Current codes expire in {rem}s")).size(13.0).color(bar_color));
                    ui_progress_bar(ui, p, frac, bar_color);
                    ui.add_space(10.0);
                }

                if let Some(reason) = &self.oath_load_error {
                    ui_banner(ui, p, ChipTone::Warn, Icon::TriangleAlert, reason, None, None);
                } else if self.oath_accounts.is_empty() {
                    ui_banner(
                        ui,
                        p,
                        ChipTone::Info,
                        Icon::Info,
                        if !hw_online {
                            "Connect your key to check for accounts."
                        } else if self.syncing {
                            "Checking accounts…"
                        } else {
                            "No accounts yet. Paste a provisioning URI or import a QR image below."
                        },
                        None,
                        None,
                    );
                } else {
                    let mut copy_req: Option<(String, String)> = None;
                    let mut compute_req: Option<(String, u8)> = None;
                    let mut delete_req: Option<String> = None;

                    for acc in &self.oath_accounts {
                        let stale = acc.computed_step != step;
                        let code_str = match (&acc.code, stale) {
                            (Some(c), false) => format_totp_display(c),
                            (Some(_), true) => "Expired".into(),
                            (None, _) => "••• •••".into(),
                        };

                        ui_row_box(ui, p, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                paint_icon_well(
                                    ui,
                                    Icon::KeyRound,
                                    p.accent_fg,
                                    p.accent_soft,
                                    32.0,
                                    15.0,
                                );
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(
                                        RichText::new(&acc.name)
                                            .size(13.5)
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                    ui.label(
                                        RichText::new(format!("{} • {} digits", acc.alg, acc.digits))
                                            .size(11.5)
                                            .color(p.text_muted),
                                    );
                                });

                                ui.add_space(14.0);
                                ui.label(
                                    RichText::new(code_str)
                                        .size(19.0)
                                        .monospace()
                                        .strong()
                                        .color(if acc.code.is_some() && !stale {
                                            p.good
                                        } else {
                                            p.text_muted
                                        }),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui_button_enabled(
                                        ui,
                                        p,
                                        BtnKind::SubtleDanger,
                                        Some(Icon::Trash2),
                                        "Delete",
                                        hw_online,
                                        Some(OFFLINE_TIP),
                                    ) {
                                        delete_req = Some(acc.name.clone());
                                    }
                                    if let Some(c) = &acc.code
                                        && !stale
                                        && ui_button(
                                            ui,
                                            p,
                                            BtnKind::Secondary,
                                            Some(Icon::Copy),
                                            "Copy",
                                        )
                                    {
                                        copy_req = Some((c.clone(), acc.name.clone()));
                                    }
                                    if ui_button_enabled(
                                        ui,
                                        p,
                                        BtnKind::Primary,
                                        Some(Icon::Eye),
                                        "Reveal Code",
                                        hw_online,
                                        Some(OFFLINE_TIP),
                                    ) {
                                        compute_req = Some((acc.name.clone(), acc.digits));
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }

                    if let Some((code, name)) = copy_req {
                        self.copy_sensitive(&code, &format!("TOTP for {name}"));
                    }
                    if let Some((name, digits)) = compute_req {
                        self.backend.send(BackendCmd::ComputeOathCode {
                            name,
                            digits,
                            period: 30,
                        });
                    }
                    if let Some(name) = delete_req {
                        self.pending_change = Some((
                            format!("Delete the one-time code account ‘{name}’ from this key? Make sure you have another way to sign in."),
                            BackendCmd::DeleteOath { name },
                        ));
                    }
                }
            },
        );

        ui.add_space(14.0);

        // Card 2: Enroll via URI or QR
        ui_card(
            ui,
            p,
            Icon::QrCode,
            "Add an account",
            Some("Paste a setup link or import a QR image. Review the account before enrolling."),
            |ui| {
                ui_field(ui, p, "otpauth:// URI", None, |ui| {
                    ui_text_input(
                        ui,
                        p,
                        &mut self.otpauth_uri_input,
                        "otpauth://totp/GitHub:you@example.com?secret=BASE32...",
                        460.0,
                        true,
                        Some(&mut self.otpauth_uri_visible),
                    );
                });
                if let Ok(account) = parse_hub_account(&self.otpauth_uri_input) {
                    ui.label(format!("Account: {} · {} digits · 30 seconds", account.name, account.digits));
                    if self.oath_accounts.iter().any(|a| a.name == account.name) {
                        ui.colored_label(p.warn, "Enrolling will replace this account’s existing secret.");
                    }
                }
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Primary,
                        Some(Icon::Plus),
                        "Enroll from URI",
                        hw_online,
                        Some(OFFLINE_TIP),
                    ) {
                        match parse_hub_account(&self.otpauth_uri_input) {
                            Ok(acc) => {
                                self.backend.send(BackendCmd::AddOath {
                                    name: acc.name,
                                    secret: acc.secret,
                                    digits: acc.digits,
                                    sha256: acc.sha256,
                                });
                                self.otpauth_uri_input.clear();
                                self.otpauth_uri_visible = false;
                            }
                            Err(e) => {
                                self.post_toast(true, format!("Invalid otpauth:// URI: {e:#}"));
                            }
                        }
                    }
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Secondary,
                        Some(Icon::FolderOpen),
                        "Import QR Image...",
                        hw_online,
                        Some(OFFLINE_TIP),
                    ) {
                        let mut dlg = FileDialog::new(Kind::Open { multiple: false });
                        dlg.title = Some("Select TOTP QR Code Image".into());
                        dlg.filters = vec![Filter::new("Images", &["png", "jpg", "jpeg", "webp"])];
                        self.dialogs.ask(dlg, DialogAction::ImportOtpQrImage);
                    }
                });
            },
        );

        ui.add_space(14.0);

        // Card 3: Manual Base32 Enrollment
        ui_card(
            ui,
            p,
            Icon::Key,
            "Enroll Manually (Base32 Secret)",
            Some("Enter an account label and shared Base32 secret directly"),
            |ui| {
                ui_field(ui, p, "Account Label", None, |ui| {
                    ui_text_input(
                        ui,
                        p,
                        &mut self.manual_oath_name,
                        "e.g. GitHub:alice",
                        360.0,
                        false,
                        None,
                    );
                });
                ui.add_space(8.0);
                ui_field(ui, p, "Base32 Secret", None, |ui| {
                    ui_text_input(
                        ui,
                        p,
                        &mut self.manual_oath_secret,
                        "JBSWY3DPEHPK3PXP",
                        360.0,
                        true,
                        Some(&mut self.manual_oath_secret_visible),
                    );
                });
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Primary,
                        Some(Icon::Plus),
                        "Enroll Manual TOTP",
                        hw_online,
                        Some(OFFLINE_TIP),
                    ) {
                        match companion_core::otpauth::decode_base32(&self.manual_oath_secret) {
                            Ok(secret) if !self.manual_oath_name.trim().is_empty() => {
                                self.backend.send(BackendCmd::AddOath {
                                    name: self.manual_oath_name.trim().to_string(),
                                    secret,
                                    digits: 6,
                                    sha256: self.manual_oath_sha256,
                                });
                                self.manual_oath_name.clear();
                                self.manual_oath_secret.clear();
                                self.manual_oath_secret_visible = false;
                            }
                            Ok(_) => self.post_toast(true, "Account label cannot be empty"),
                            Err(e) => self.post_toast(true, format!("Invalid Base32 secret: {e:#}")),
                        }
                    }
                    if let Some(use_sha256) = ui_segmented(
                        ui,
                        p,
                        &[(false, None, "SHA-1"), (true, None, "SHA-256")],
                        self.manual_oath_sha256,
                    ) {
                        self.manual_oath_sha256 = use_sha256;
                    }
                });
            },
        );
    }

    fn ui_passkeys(&mut self, ui: &mut Ui, p: Palette) {
        let hw_online = self.dongle.is_some();
        if !hw_online {
            ui_banner(
                ui,
                p,
                ChipTone::Warn,
                Icon::ShieldOff,
                "Reconnect your key to view passkeys or test signing.",
                None,
                None,
            );
            ui.add_space(12.0);
        }

        ui_card(
            ui,
            p,
            Icon::KeyRound,
            "Saved passkeys",
            Some("Enter your key’s FIDO2 PIN to view and manage discoverable credentials."),
            |ui| {
                ui_field(ui, p, "FIDO2 PIN", None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui_text_input(
                            ui,
                            p,
                            &mut self.passkey_pin_input,
                            "Enter FIDO2 PIN...",
                            280.0,
                            false,
                            Some(&mut self.passkey_pin_visible),
                        );
                        if ui_button_enabled(
                            ui,
                            p,
                            BtnKind::Primary,
                            Some(Icon::Eye),
                            "Load Passkeys",
                            hw_online,
                            Some(OFFLINE_TIP),
                        ) {
                            if self.passkey_pin_input.len() < 4 {
                                self.post_toast(
                                    true,
                                    "Enter your FIDO2 PIN (at least 4 characters)",
                                );
                            } else {
                                self.passkey_inventory = None;
                                self.backend.send(BackendCmd::ListPasskeys {
                                    pin: self.passkey_pin_input.clone(),
                                });
                            }
                        }
                    });
                });

                if let Some(inv) = &self.passkey_inventory {
                    ui.add_space(12.0);
                    ui_pill(
                        ui,
                        p,
                        ChipTone::Info,
                        Some(Icon::KeyRound),
                        &format!(
                            "Stored: {}  •  Remaining Slots: {}",
                            inv.existing_resident_creds, inv.max_remaining_creds
                        ),
                    );
                    ui.add_space(8.0);

                    if inv.passkeys.is_empty() {
                        ui_row_box(ui, p, |ui| {
                            ui.label(
                                RichText::new("No discoverable passkeys stored on the dongle.")
                                    .size(13.0)
                                    .color(p.text_muted),
                            );
                        });
                    } else {
                        let mut to_delete: Option<(String, String)> = None;
                        for pk in &inv.passkeys {
                            let user_label = if !pk.user_name.is_empty() {
                                pk.user_name.clone()
                            } else {
                                pk.user_display_name.clone()
                            };
                            let alg_tone = if pk.alg == Some(-48) {
                                ChipTone::Purple
                            } else {
                                ChipTone::Accent
                            };
                            ui_row_box(ui, p, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    paint_icon_well(
                                        ui,
                                        Icon::Globe,
                                        p.accent_fg,
                                        p.accent_soft,
                                        32.0,
                                        15.0,
                                    );
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(&pk.rp_id)
                                                    .size(13.5)
                                                    .strong()
                                                    .color(p.text_primary),
                                            );
                                            ui_pill(
                                                ui,
                                                p,
                                                alg_tone,
                                                Some(if pk.alg == Some(-48) {
                                                    Icon::Sparkles
                                                } else {
                                                    Icon::Key
                                                }),
                                                pk.alg_label(),
                                            );
                                            ui_pill(
                                                ui,
                                                p,
                                                ChipTone::Neutral,
                                                Some(Icon::Fingerprint),
                                                pk.cred_protect_label(),
                                            );
                                        });
                                        ui.label(
                                            RichText::new(format!(
                                                "{user_label}  •  id: {}...",
                                                &pk.cred_id_hex[..12.min(pk.cred_id_hex.len())]
                                            ))
                                            .size(11.5)
                                            .monospace()
                                            .color(p.text_muted),
                                        );
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui_button_enabled(
                                            ui,
                                            p,
                                            BtnKind::SubtleDanger,
                                            Some(Icon::Trash2),
                                            "Delete",
                                            hw_online,
                                            Some(OFFLINE_TIP),
                                        ) {
                                            to_delete = Some((pk.cred_id_hex.clone(), format!("{} ({user_label})", pk.rp_id)));
                                        }
                                    });
                                });
                            });
                            ui.add_space(6.0);
                        }
                        if let Some((cred_id_hex, label)) = to_delete {
                            self.pending_change = Some((
                                format!("Delete the passkey for {label}? Make sure you have another way to sign in."),
                                BackendCmd::DeletePasskey {
                                    pin: self.passkey_pin_input.clone(),
                                    cred_id_hex,
                                },
                            ));
                        }
                    }
                }
            },
        );

        ui.add_space(14.0);

        ui_card(
            ui,
            p,
            Icon::Sparkles,
            "Post-quantum signing test",
            Some("Creates a test credential on the key, signs a challenge and checks the ML-DSA-44 signature."),
            |ui| {
                ui_field(ui, p, "Relying Party (RP ID)", None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui_text_input(
                            ui,
                            p,
                            &mut self.pq_rp_input,
                            "opensk-pq.example",
                            280.0,
                            true,
                            None,
                        );
                        if ui_button_enabled(
                            ui,
                            p,
                            BtnKind::Secondary,
                            Some(Icon::Sparkles),
                            "Run ML-DSA-44 Self-Test",
                            hw_online,
                            Some(OFFLINE_TIP),
                        ) {
                            self.pq_last_result = None;
                            self.backend.send(BackendCmd::RunPqSelfTest {
                                rp_id: self.pq_rp_input.trim().to_string(),
                            });
                        }
                    });
                });
                if let Some((res, verified)) = &self.pq_last_result {
                    ui.add_space(10.0);
                    let (tone, icon) = if *verified {
                        (ChipTone::Good, Icon::CircleCheck)
                    } else {
                        (ChipTone::Bad, Icon::TriangleAlert)
                    };
                    ui_banner(ui, p, tone, icon, res, None, None);
                }
            },
        );
    }

    fn ui_pairing(&mut self, ui: &mut Ui, p: Palette) {
        let hw_online = self.dongle.is_some();

        // Card 1: Pinned Noise_XXhfs Peers (N / 4)
        let paired_count = self.dongle.as_ref().map(|d| d.paired_peers);
        let title = paired_count.map_or_else(
            || "Paired devices".to_owned(),
            |count| format!("Paired devices · {count} of 4"),
        );
        ui_card(
            ui,
            p,
            Icon::Users,
            &title,
            Some("Only trusted devices can open an encrypted connection to your key."),
            |ui| {
                if let Some(st) = &self.status {
                    ui_row_box(ui, p, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            paint_icon_well(
                                ui,
                                Icon::Monitor,
                                p.good,
                                p.good_soft,
                                32.0,
                                15.0,
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("This computer")
                                            .size(13.0)
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                    ui_pill(
                                        ui,
                                        p,
                                        ChipTone::Good,
                                        Some(Icon::KeyRound),
                                        &st.secret_storage,
                                    );
                                });
                                let fp = self
                                    .local_peer_fp
                                    .as_deref()
                                    .unwrap_or("unknown");
                                ui.label(
                                    RichText::new(format!(
                                        "Static X25519 fp: {fp}  •  Target BLE: {}",
                                        st.dongle_ble_addr
                                    ))
                                    .size(11.5)
                                    .monospace()
                                    .color(p.text_muted),
                                );
                            });
                        });
                    });
                    ui.add_space(6.0);
                    if let Some(count) = paired_count {
                        let remaining = 4u8.saturating_sub(count);
                        ui.label(RichText::new(format!("Available pairing slots: {remaining}"))
                            .size(13.0).color(p.text_secondary));
                    }
                } else {
                    ui.label(RichText::new("Reconnect to check paired devices. For first-time setup, connect your key with a USB cable.")
                        .size(13.0).color(p.text_secondary));
                }
            },
        );

        ui.add_space(14.0);

        // Card 2: USB TOFU & SPAKE2+ QR Commissioning
        ui_card(
            ui,
            p,
            Icon::QrCode,
            "Connect a device",
            Some("Use USB for this computer. For another device, create a single-use pairing code valid for five minutes."),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Primary,
                        Some(Icon::QrCode),
                        "Create pairing QR",
                        hw_online && !self.syncing && self.dongle.as_ref().is_some_and(|d| d.spake2 && d.paired_peers < 4),
                        Some("Requires a connected key with QR pairing support and a free slot."),
                    ) {
                        let did = self.dongle.as_ref().map(|d| d.did).unwrap_or([0u8; 4]);
                        self.clear_pairing();
                        self.backend.send(BackendCmd::ArmSpake2Qr { did });
                    }
                    if ui_button(
                        ui,
                        p,
                        BtnKind::Secondary,
                        Some(Icon::Usb),
                        "Pair over USB",
                    ) {
                        self.backend.send(BackendCmd::UsbTofuPair);
                    }
                });

                if let (Some(code), Some(uri), Some(armed_at)) =
                    (&self.spake2_code, &self.spake2_uri, self.spake2_armed_at)
                {
                    let elapsed = armed_at.elapsed().as_secs();
                    let ttl_left = PAIRING_WINDOW.as_secs().saturating_sub(elapsed);
                    ui.add_space(14.0);

                    ui_row_box(ui, p, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui_pill(
                                ui,
                                p,
                                if ttl_left > 0 {
                                    ChipTone::Good
                                } else {
                                    ChipTone::Bad
                                },
                                Some(Icon::Timer),
                                &if ttl_left > 0 {
                                    format!("SPAKE2+ Armed — {ttl_left}s remaining")
                                } else {
                                    "Expired — re-arm a fresh code".into()
                                },
                            );

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui_button(
                                    ui,
                                    p,
                                    BtnKind::Secondary,
                                    Some(Icon::Save),
                                    "Export QR PNG...",
                                ) {
                                    let mut dlg = FileDialog::new(Kind::Save);
                                    dlg.title = Some("Save SPAKE2+ Pairing QR PNG".into());
                                    dlg.file_name = Some("opensk-ble-pair.png".into());
                                    dlg.filters = vec![Filter::new("PNG Image", &["png"])];
                                    self.dialogs.ask(
                                        dlg,
                                        DialogAction::ExportSpake2QrPng { uri: uri.clone() },
                                    );
                                }
                            });
                        });

                        ui.add_space(12.0);
                        ui.horizontal_top(|ui| {
                            if let Some(tex) = &self.spake2_qr_tex {
                                Frame::new()
                                    .fill(Color32::WHITE)
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.image((tex.id(), Vec2::splat(200.0)));
                                    });
                                ui.add_space(14.0);
                            }
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("ONE-TIME PAIRING CODE")
                                        .size(10.5)
                                        .strong()
                                        .color(p.text_muted),
                                );
                                ui.label(
                                    RichText::new(code)
                                        .size(18.0)
                                        .monospace()
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new("PROVISIONING URI")
                                        .size(10.5)
                                        .strong()
                                        .color(p.text_muted),
                                );
                                ui.label(
                                    RichText::new(uri)
                                        .size(11.5)
                                        .monospace()
                                        .color(p.text_muted),
                                );
                            });
                        });
                    });
                }
            },
        );

        ui.add_space(14.0);

        ui_card(
            ui,
            p,
            Icon::Wifi,
            "Remote access",
            Some("Planned feature"),
            |ui| {
                ui_banner(
                    ui,
                    p,
                    ChipTone::Info,
                    Icon::Info,
                    "Remote sign-in is not available here. Use a local connection to your key.",
                    None,
                    None,
                );
            },
        );
    }

    fn ui_recovery(&mut self, ui: &mut Ui, p: Palette) {
        let hw_online = self.dongle.is_some();

        ui_banner(
            ui,
            p,
            ChipTone::Info,
            Icon::ShieldCheck,
            "Keep the 24-word recovery phrase offline. You need the same phrase to restore an encrypted backup on a replacement key.",
            None,
            None,
        );
        ui.add_space(14.0);

        // Card 1: Encrypted State Snapshot
        ui_card(
            ui,
            p,
            Icon::HardDrive,
            "Tier-2 Encrypted State Snapshot",
            Some("Export or restore an authenticated encrypted snapshot of dongle state"),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Primary,
                        Some(Icon::Download),
                        "Export Encrypted Backup...",
                        hw_online,
                        Some(OFFLINE_TIP),
                    ) {
                        let mut dlg = FileDialog::new(Kind::Save);
                        dlg.title = Some("Export Tier-2 AEAD Backup".into());
                        dlg.file_name = Some("opensk-ble-backup.aead".into());
                        dlg.filters = vec![Filter::new("OpenSK Backup", &["aead", "bin"])];
                        self.dialogs.ask(dlg, DialogAction::ExportTier2Backup);
                    }
                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Secondary,
                        Some(Icon::Upload),
                        "Import Encrypted Backup...",
                        hw_online,
                        Some(OFFLINE_TIP),
                    ) {
                        let mut dlg = FileDialog::new(Kind::Open { multiple: false });
                        dlg.title = Some("Import Tier-2 AEAD Backup".into());
                        dlg.filters = vec![Filter::new("OpenSK Backup", &["aead", "bin"])];
                        self.dialogs.ask(dlg, DialogAction::ImportTier2Backup);
                    }
                });
            },
        );

        ui.add_space(14.0);

        // Card 2: Generate New 24-Word Seed
        ui_card(
            ui,
            p,
            Icon::Key,
            "New recovery phrase",
            Some("Generate a 24-word phrase locally. It is not written to your key until you confirm."),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui_button(
                        ui,
                        p,
                        BtnKind::Secondary,
                        Some(Icon::Sparkles),
                        "Generate 24 words",
                    ) {
                        let mut ent = [0u8; 32];
                        OsRng.fill_bytes(&mut ent);
                        if let Ok(m) = Mnemonic::from_entropy(&ent) {
                            self.generated_mnemonic = m.to_string();
                            self.generated_entropy_source = Some("Host OS-CSPRNG (256-bit)");
                        }
                    }
                    if !self.generated_mnemonic.is_empty() {
                        let phrase = self.generated_mnemonic.clone();
                        if ui_button(
                            ui,
                            p,
                            BtnKind::Secondary,
                            Some(Icon::Copy),
                            "Copy 24 Words (Auto-Clear)",
                        ) {
                            self.copy_sensitive(&phrase, "24-word recovery phrase");
                        }
                        if ui_button_enabled(
                            ui,
                            p,
                            BtnKind::Primary,
                            Some(Icon::Upload),
                            "Provision Seed to Dongle",
                            hw_online,
                            Some(OFFLINE_TIP),
                        ) {
                            self.pending_change = Some((
                                "Write this recovery phrase to the key? It replaces the existing seed. Save the new words offline first.".into(),
                                BackendCmd::ProvisionBip39Seed { mnemonic: phrase },
                            ));
                        }
                    }
                });

                if !self.generated_mnemonic.is_empty() {
                    ui.add_space(10.0);
                    if let Some(src) = self.generated_entropy_source {
                        ui_pill(ui, p, ChipTone::Accent, Some(Icon::ShieldCheck), src);
                        ui.add_space(6.0);
                    }
                    let phrase = self.generated_mnemonic.clone();
                    ui_banner(
                        ui,
                        p,
                        ChipTone::Warn,
                        Icon::TriangleAlert,
                        "Write these 24 words down offline before provisioning:",
                        Some(&phrase),
                        None,
                    );
                }
            },
        );

        ui.add_space(14.0);

        // Card 3: Danger Zone — Restore Seed
        ui_danger_card(
            ui,
            p,
            Icon::TriangleAlert,
            "Restore an existing recovery phrase",
            Some("Provisioning a recovery phrase overwrites the master seed stored on your nRF52840"),
            |ui| {
                ui_field(
                    ui,
                    p,
                    "24-Word BIP39 Mnemonic",
                    Some("Enter all 24 words separated by single spaces"),
                    |ui| {
                        ui_text_area(
                            ui,
                            p,
                            "restore_bip39_mnemonic",
                            &mut self.restore_mnemonic_input,
                            "word1 word2 ... word24",
                            3,
                        );
                    },
                );

                ui.add_space(8.0);
                ui.checkbox(
                    &mut self.confirm_restore_seed,
                    RichText::new(
                        "I understand this will overwrite the seed on the connected nRF52840",
                    )
                    .size(12.5)
                    .color(p.text_primary),
                );
                ui.add_space(8.0);

                if ui_button_enabled(
                    ui,
                    p,
                    BtnKind::Danger,
                    Some(Icon::RotateCcw),
                    "Restore Seed onto nRF52840",
                    hw_online,
                    Some(OFFLINE_TIP),
                ) {
                    let m = self.restore_mnemonic_input.trim().to_string();
                    if m.is_empty() {
                        self.post_toast(true, "Enter your 24-word BIP39 mnemonic first");
                    } else if !self.confirm_restore_seed {
                        self.post_toast(
                            true,
                            "Check the confirmation box before overwriting the hardware seed",
                        );
                    } else {
                        self.backend
                            .send(BackendCmd::ProvisionBip39Seed { mnemonic: m });
                        self.restore_mnemonic_input.clear();
                        self.confirm_restore_seed = false;
                    }
                }
            },
        );
    }

    fn ui_security(&mut self, ui: &mut Ui, p: Palette) {
        let hw_online = self.dongle.is_some();
        let pin_set = self.pin_info.as_ref().is_some_and(|pi| pi.pin_set);
        let always_uv = self
            .pin_info
            .as_ref()
            .map(|pi| pi.always_uv)
            .or_else(|| self.dongle.as_ref().map(|d| d.always_uv))
            .unwrap_or(false);

        if !hw_online || self.pin_info.is_none() {
            ui_banner(
                ui,
                p,
                ChipTone::Warn,
                Icon::ShieldOff,
                "PIN and verification status unavailable. Reconnect or refresh the key to edit these settings.",
                None,
                None,
            );
            ui.add_space(12.0);
        }

        if let Some(pin) = &self.pin_info {
            let min_pin = pin.min_pin_length.unwrap_or(4).max(4) as usize;
            let pin_available = !pin.power_cycle_required && pin.pin_retries != Some(0);
            if !pin_available {
                let warning = if pin.pin_retries == Some(0) {
                    "No PIN attempts left. PIN changes are locked."
                } else {
                    "Unplug and reconnect your key, then refresh before another PIN attempt."
                };
                ui_banner(ui, p, ChipTone::Bad, Icon::TriangleAlert, warning, None, None);
            }
            // Card 1: FIDO2 PIN + Live Retry Counter
            ui_card(
                ui,
                p,
                Icon::Lock,
                if pin_set {
                    "Change FIDO2 PIN"
                } else {
                    "Set Initial FIDO2 PIN"
                },
                Some(&format!("At least {min_pin} characters, up to 63 bytes.")),
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui_pill(
                            ui,
                            p,
                            if pin_set {
                                ChipTone::Good
                            } else {
                                ChipTone::Warn
                            },
                            Some(Icon::Lock),
                            if pin_set { "PIN: Set" } else { "PIN: Not Set" },
                        );
                        if let Some(pin) = &self.pin_info {
                            let retries_lbl = match pin.pin_retries {
                                Some(r) => format!("Retries Remaining: {r} / 8"),
                                None => "Retries: n/a".into(),
                            };
                            let r_tone = match pin.pin_retries {
                                Some(0..=2) => ChipTone::Bad,
                                Some(3..=5) => ChipTone::Warn,
                                _ => ChipTone::Info,
                            };
                            ui_pill(ui, p, r_tone, Some(Icon::ShieldCheck), &retries_lbl);
                            ui_pill(
                                ui,
                                p,
                                ChipTone::Neutral,
                                None,
                                &format!("Min Length: {}", pin.min_pin_length.unwrap_or(4)),
                            );
                        }
                    });
                    ui.add_space(12.0);

                    if pin_set {
                        ui_field(ui, p, "Current PIN", None, |ui| {
                            ui_text_input(
                                ui,
                                p,
                                &mut self.pin_old_input,
                                "Enter current PIN",
                                320.0,
                                false,
                                Some(&mut self.pin_old_visible),
                            );
                        });
                        ui.add_space(8.0);
                    }

                    ui_field(ui, p, "New PIN", None, |ui| {
                        ui_text_input(
                            ui,
                            p,
                            &mut self.pin_new_input,
                            &format!("At least {min_pin} characters"),
                            320.0,
                            false,
                            Some(&mut self.pin_new_visible),
                        );
                    });
                    ui.add_space(8.0);

                    ui_field(ui, p, "Confirm New PIN", None, |ui| {
                        ui_text_input(
                            ui,
                            p,
                            &mut self.pin_confirm_input,
                            "Re-enter new PIN",
                            320.0,
                            false,
                            Some(&mut self.pin_confirm_visible),
                        );
                    });
                    ui.add_space(12.0);

                    if ui_button_enabled(
                        ui,
                        p,
                        BtnKind::Primary,
                        Some(Icon::Lock),
                        if pin_set { "Change PIN" } else { "Set PIN" },
                        hw_online && pin_available && !self.syncing,
                        Some("Read the PIN status and check remaining retries."),
                    ) {
                        if self.pin_new_input.chars().count() < min_pin || self.pin_new_input.len() > 63 || self.pin_new_input.contains('\0') {
                            self.post_toast(true, format!("Use at least {min_pin} characters and no more than 63 bytes"));
                        } else if self.pin_new_input != self.pin_confirm_input {
                            self.post_toast(true, "New PIN and confirmation do not match");
                        } else if pin_set {
                            self.backend.send(BackendCmd::ChangePin {
                                old_pin: std::mem::take(&mut self.pin_old_input),
                                new_pin: std::mem::take(&mut self.pin_new_input),
                            });
                            self.pin_confirm_input.clear();
                        } else {
                            self.backend.send(BackendCmd::SetPin {
                                new_pin: std::mem::take(&mut self.pin_new_input),
                            });
                            self.pin_confirm_input.clear();
                        }
                    }
                },
            );

            ui.add_space(14.0);

            // Card 2: alwaysUv Policy
            ui_card(
                ui,
                p,
                Icon::Fingerprint,
                "User Verification Policy (alwaysUv)",
                Some("Require PIN verification on every FIDO2 assertion"),
                |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Current Policy:")
                                .size(12.5)
                                .color(p.text_muted),
                        );
                        ui_pill(
                            ui,
                            p,
                            if always_uv {
                                ChipTone::Good
                            } else {
                                ChipTone::Neutral
                            },
                            Some(Icon::Fingerprint),
                            if always_uv { "ENABLED" } else { "DISABLED" },
                        );
                    });
                    ui.add_space(10.0);

                    ui_field(ui, p, "FIDO2 PIN", None, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui_text_input(
                                ui,
                                p,
                                &mut self.uv_pin_input,
                                "PIN required to toggle",
                                280.0,
                                false,
                                Some(&mut self.uv_pin_visible),
                            );
                            if ui_button_enabled(
                                ui,
                                p,
                                BtnKind::Secondary,
                                Some(Icon::ShieldCheck),
                                if always_uv {
                                    "Disable alwaysUv"
                                } else {
                                    "Enable alwaysUv"
                                },
                                hw_online && pin_available && pin_set && !self.syncing,
                                Some("Requires a working PIN and a connected key."),
                            ) {
                                if self.uv_pin_input.len() < 4 {
                                    self.post_toast(true, "Enter your FIDO2 PIN to toggle alwaysUv");
                                } else {
                                    self.backend.send(BackendCmd::ToggleAlwaysUv {
                                        pin: std::mem::take(&mut self.uv_pin_input),
                                    });
                                }
                            }
                        });
                    });
                },
            );

            ui.add_space(14.0);

        }

        // Card 3: Appearance & Hub Settings (Segmented controls!)
        ui_card(
            ui,
            p,
            Icon::SlidersHorizontal,
            "Desktop preferences",
            Some("These settings are saved on this computer, even when your key is offline."),
            |ui| {
                egui::Grid::new("security_prefs_grid")
                    .num_columns(2)
                    .spacing(vec2(24.0, 14.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new("Theme").size(13.0).color(p.text_muted));
                        if let Some(mode) = ui_segmented(
                            ui,
                            p,
                            &[
                                (ThemeModePref::System, Some(Icon::Monitor), "System"),
                                (ThemeModePref::Dark, Some(Icon::Moon), "Dark"),
                                (ThemeModePref::Light, Some(Icon::Sun), "Light"),
                            ],
                            self.prefs.theme_mode,
                        ) {
                            self.prefs.theme_mode = mode;
                            self.root_env.mode = mode.to_mode_choice();
                            self.settings.update(|s| s.theme_mode = mode);
                        }
                        ui.end_row();

                        ui.label(RichText::new("Motion").size(13.0).color(p.text_muted));
                        if let Some(reduce) = ui_segmented(
                            ui, p, &[(false, None, "Standard"), (true, None, "Reduced")],
                            self.prefs.reduce_motion,
                        ) {
                            self.prefs.reduce_motion = reduce;
                            self.settings.update(|s| s.reduce_motion = reduce);
                        }
                        ui.end_row();

                        ui.label(
                            RichText::new("Clipboard Auto-Clear")
                                .size(13.0)
                                .color(p.text_muted),
                        );
                        if let Some(secs) = ui_segmented(
                            ui,
                            p,
                            &[
                                (15u64, Some(Icon::Timer), "15s"),
                                (30u64, Some(Icon::Timer), "30s"),
                                (60u64, Some(Icon::Timer), "60s"),
                            ],
                            self.prefs.clipboard_clear_secs,
                        ) {
                            self.prefs.clipboard_clear_secs = secs;
                            self.settings.update(|s| s.clipboard_clear_secs = secs);
                        }
                        ui.end_row();
                    });
            },
        );
    }
}

impl ShellApp for HubApp {
    fn frame_input(&mut self) -> FrameInput {
        FrameInput::new(self.root_env.clone()).external_modal(self.dialogs.is_open())
    }

    fn logic(&mut self, ctx: &Context) {
        self.drain_backend_events();
        if self.spake2_armed_at.is_some_and(|t| t.elapsed() >= PAIRING_WINDOW) {
            self.clear_pairing();
            self.post_toast(true, "Pairing window closed. Generate a new code to pair.");
        }
        let step = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs() / 30);
        for account in &mut self.oath_accounts {
            if step != Some(account.computed_step) {
                account.code = None;
            }
        }
        self.drain_dialog_answers();
        self.step_screenshot_capture(ctx);
        if let Some(deadline) = self.clipboard_clear_at
            && Instant::now() >= deadline
        {
            self.clipboard_clear_at = None;
            if self.clipboard.holds_ours() {
                match self.clipboard.write_text("") {
                    Ok(_) => self.post_toast(false, "Cleared sensitive value from clipboard"),
                    Err(e) => self.post_toast(true, format!("Could not clear clipboard: {e}")),
                }
            }
        }
    }

    fn tick(&mut self, now: Instant) -> Option<Instant> {
        let mut next = self.settings.tick(now);
        let needs_1s_tick = self.active_tab == Tab::Authenticator
            || self.oath_accounts.iter().any(|a| a.code.is_some())
            || self.spake2_armed_at.is_some()
            || self.clipboard_clear_at.is_some();
        if needs_1s_tick {
            let one_sec = now + Duration::from_secs(1);
            next = Some(next.map_or(one_sec, |d| d.min(one_sec)));
        }
        next
    }

    fn close_requested(&mut self) -> CloseDecision {
        self.settings.flush();
        if !self.quit_requested && craft_quit::quit() {
            return CloseDecision::Hold;
        }
        CloseDecision::Close
    }

    fn ui(&mut self, ui: &mut Ui) {
        AppShell::new(WindowKey::main())
            .body_label(crate::TITLE)
            .body(|ui, _, app: &mut HubApp| {
                app.render_workspace(ui);
            })
            .show(ui, self);

        self.confirm_change(ui.ctx());
        self.dialogs.show_pending::<NoParent>(None);
    }
}

struct NoParent;

impl raw_window_handle::HasWindowHandle for NoParent {
    fn window_handle(
        &self,
    ) -> Result<raw_window_handle::WindowHandle<'_>, raw_window_handle::HandleError> {
        Err(raw_window_handle::HandleError::Unavailable)
    }
}

impl raw_window_handle::HasDisplayHandle for NoParent {
    fn display_handle(
        &self,
    ) -> Result<raw_window_handle::DisplayHandle<'_>, raw_window_handle::HandleError> {
        Err(raw_window_handle::HandleError::Unavailable)
    }
}

#[test]
fn reject_unrepresentable_hub_period() {
    let uri = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP";
    assert!(parse_hub_account(uri).is_ok());
    assert!(parse_hub_account(&format!("{uri}&period=60")).is_err());
}
