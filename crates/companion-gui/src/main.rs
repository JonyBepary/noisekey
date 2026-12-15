//! Noise Key desktop app (`storytold/craft-libs`).

mod app;
mod backend;
mod brand;
mod qr;
mod settings;
mod ui_kit;

use craft_behavior::placement::Defaults;
use craft_ui::shell::app::AppSpec;

const APP_ID: &str = "opensk-ble-hub";
pub(crate) const TITLE: &str = "Noise Key";
const WINDOW_DEFAULT: [f32; 2] = [980.0, 680.0];
const WINDOW_MIN: [f32; 2] = [740.0, 520.0];

fn main() {
    let mut screenshot_dir: Option<std::path::PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--screenshot-dir"
            && let Some(dir) = args.next()
        {
            screenshot_dir = Some(std::path::PathBuf::from(dir));
        }
    }

    let spec = AppSpec::new(APP_ID, TITLE, Defaults::new(WINDOW_DEFAULT, WINDOW_MIN))
        .icon(brand::ICON);
    if let Err(err) = craft_ui::shell::app::run(spec, move |ctx| {
        app::HubApp::open_with_capture(ctx, screenshot_dir)
    }) {
        eprintln!("opensk-ble-hub exited with error: {err}");
        std::process::exit(1);
    }
}
