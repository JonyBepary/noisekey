//! Persistent GUI settings backed by `craft-settings` (`config.toml`, atomic + comment-preserving).

use craft_settings::{Location, Settings, SettingsStore};
use craft_theme::ModeChoice;
use serde::{Deserialize, Serialize};
use web_time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeModePref {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemeModePref {
    pub fn to_mode_choice(self) -> ModeChoice {
        match self {
            ThemeModePref::System => ModeChoice::System,
            ThemeModePref::Dark => ModeChoice::Dark,
            ThemeModePref::Light => ModeChoice::Light,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubSettings {
    pub theme_mode: ThemeModePref,
    pub clipboard_clear_secs: u64,
    pub active_tab: u8,
    pub reduce_motion: bool,
}

impl Default for HubSettings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeModePref::System,
            clipboard_clear_secs: 30,
            active_tab: 0,
            reduce_motion: false,
        }
    }
}

impl Settings for HubSettings {
    const APP_ID: &'static str = "opensk-ble-hub";
    const SCHEMA_VERSION: u32 = 1;
}

pub struct PersistedSettings {
    store: SettingsStore<HubSettings>,
}

impl PersistedSettings {
    pub fn open() -> Self {
        let (store, _report) = SettingsStore::<HubSettings>::open(Location::Auto);
        Self { store }
    }

    pub fn get(&self) -> HubSettings {
        self.store.get().clone()
    }

    pub fn update(&mut self, f: impl FnOnce(&mut HubSettings)) {
        self.store.update(f);
    }

    pub fn tick(&mut self, now: Instant) -> Option<Instant> {
        self.store.tick(now).next_deadline
    }

    pub fn flush(&mut self) {
        let _ = self.store.flush();
    }
}
