//! Pluggable OS Keystore (`SecretStore`) and non-secret pairing metadata storage.
//!
//! Security property: the host static X25519 pairing secret is stored in the OS credential
//! store (`org.freedesktop.secrets` on Linux, Keychain on macOS, Credential Manager on Windows)
//! and is NEVER written as plaintext JSON on disk. Legacy plaintext `pairing.json` files are
//! migrated transparently on first load and rewritten without secret material.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEYRING_SERVICE: &str = "opensk-ble";
pub const DEFAULT_SECRET_ID: &str = "host-x25519-static-v1";

/// Abstraction over platform-native secret storage (OS Keyring / Keychain / StrongBox / Memory).
pub trait SecretStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn get_secret(&self, key_id: &str) -> Result<Option<[u8; 32]>>;
    fn set_secret(&self, key_id: &str, secret: &[u8; 32]) -> Result<()>;
    fn delete_secret(&self, key_id: &str) -> Result<()>;
}

/// Platform OS Keyring store (`keyring` v4: Secret Service / Keychain / Windows Credential Manager).
#[derive(Debug, Default)]
pub struct OsKeyringStore;

impl SecretStore for OsKeyringStore {
    fn backend_name(&self) -> &'static str {
        "os-keyring"
    }

    fn get_secret(&self, key_id: &str) -> Result<Option<[u8; 32]>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, key_id)
            .map_err(|e| anyhow!("OS keyring unavailable: {e}"))?;
        match entry.get_password() {
            Ok(hex_str) => {
                let bytes = hex::decode(hex_str.trim())
                    .context("Invalid hex secret in OS keyring")?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("Invalid secret length in OS keyring"))?;
                Ok(Some(arr))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(anyhow!("OS keyring read failed: {e}")),
        }
    }

    fn set_secret(&self, key_id: &str, secret: &[u8; 32]) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, key_id)
            .map_err(|e| anyhow!("OS keyring unavailable: {e}"))?;
        let mut encoded = hex::encode(secret);
        let res = entry
            .set_password(&encoded)
            .map_err(|e| anyhow!("OS keyring write failed: {e}"));
        encoded.zeroize();
        res
    }

    fn delete_secret(&self, key_id: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, key_id)
            .map_err(|e| anyhow!("OS keyring unavailable: {e}"))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(anyhow!("OS keyring delete failed: {e}")),
        }
    }
}

/// In-memory `SecretStore` for unit and integration tests.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<String, [u8; 32]>>,
}

impl SecretStore for MemorySecretStore {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    fn get_secret(&self, key_id: &str) -> Result<Option<[u8; 32]>> {
        Ok(self.entries.lock().unwrap().get(key_id).copied())
    }

    fn set_secret(&self, key_id: &str, secret: &[u8; 32]) -> Result<()> {
        self.entries
            .lock()
            .unwrap()
            .insert(key_id.to_string(), *secret);
        Ok(())
    }

    fn delete_secret(&self, key_id: &str) -> Result<()> {
        self.entries.lock().unwrap().remove(key_id);
        Ok(())
    }
}

/// Non-secret pairing metadata persisted on disk (`pairing.json`).
/// Never contains `host_static_secret_hex` once saved/migrated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingMetadata {
    pub host_static_pub_hex: String,
    pub dongle_static_pub_hex: String,
    pub dongle_ble_addr: String,
    #[serde(default)]
    pub dongle_did_hex: Option<String>,
    #[serde(default = "default_secret_id")]
    pub secret_key_id: String,
    #[serde(default = "default_secret_storage")]
    pub secret_storage: String,
}

fn default_secret_id() -> String {
    DEFAULT_SECRET_ID.to_string()
}

fn default_secret_storage() -> String {
    "os-keyring".to_string()
}

/// Legacy v1.0/v1.1 on-disk format that stored plaintext `host_static_secret_hex`.
#[derive(Debug, Deserialize)]
struct DiskPairingFile {
    #[serde(default)]
    host_static_secret_hex: Option<String>,
    host_static_pub_hex: String,
    dongle_static_pub_hex: String,
    dongle_ble_addr: String,
    #[serde(default)]
    dongle_did_hex: Option<String>,
    #[serde(default = "default_secret_id")]
    secret_key_id: String,
    #[serde(default = "default_secret_storage")]
    secret_storage: String,
}

/// Runtime pairing credentials (secret held in memory and zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LoadedPairing {
    #[zeroize(skip)]
    pub meta: PairingMetadata,
    host_secret: [u8; 32],
    dongle_pub: [u8; 32],
}

impl LoadedPairing {
    pub fn host_secret(&self) -> [u8; 32] {
        self.host_secret
    }

    pub fn dongle_pub(&self) -> [u8; 32] {
        self.dongle_pub
    }

    pub fn dongle_did4(&self) -> Option<[u8; 4]> {
        let hex_str = self.meta.dongle_did_hex.as_deref()?;
        let bytes = hex::decode(hex_str).ok()?;
        bytes.try_into().ok()
    }
}

pub fn default_pairing_path() -> Result<PathBuf> {
    let home = std::env::var("HOME").context("HOME env var not set")?;
    let primary = PathBuf::from(&home).join(".config/opensk-ble/pairing.json");
    if primary.exists() {
        return Ok(primary);
    }
    if let Ok(sudo_user) = std::env::var("SUDO_USER")
        && !sudo_user.is_empty()
        && sudo_user != "root"
    {
        let sudo_path = PathBuf::from("/home")
            .join(sudo_user)
            .join(".config/opensk-ble/pairing.json");
        if sudo_path.exists() {
            return Ok(sudo_path);
        }
    }
    Ok(primary)
}

/// Atomically writes a file via same-directory temp file + rename + `0600` permissions.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Saves non-secret metadata to `path` and seals the 32-byte host static secret into `store`.
pub fn save_pairing(
    path: &Path,
    store: &dyn SecretStore,
    mut meta: PairingMetadata,
    host_secret: &[u8; 32],
) -> Result<LoadedPairing> {
    meta.secret_storage = store.backend_name().to_string();
    store.set_secret(&meta.secret_key_id, host_secret)?;
    let json = serde_json::to_string_pretty(&meta)?;
    atomic_write_private(path, json.as_bytes())?;

    let dongle_pub: [u8; 32] = hex::decode(&meta.dongle_static_pub_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid dongle_static_pub_hex length"))?;
    Ok(LoadedPairing {
        meta,
        host_secret: *host_secret,
        dongle_pub,
    })
}

/// Loads pairing config from `path` + `store`.
/// Automatically migrates any legacy plaintext `host_static_secret_hex` into `store` and
/// atomically rewrites `path` with the plaintext secret stripped.
pub fn load_or_migrate_pairing(path: &Path, store: &dyn SecretStore) -> Result<LoadedPairing> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read pairing config at {}", path.display()))?;
    let raw: DiskPairingFile = serde_json::from_str(&text)?;

    let mut meta = PairingMetadata {
        host_static_pub_hex: raw.host_static_pub_hex,
        dongle_static_pub_hex: raw.dongle_static_pub_hex,
        dongle_ble_addr: raw.dongle_ble_addr,
        dongle_did_hex: raw.dongle_did_hex,
        secret_key_id: raw.secret_key_id,
        secret_storage: raw.secret_storage,
    };

    let dongle_pub: [u8; 32] = hex::decode(&meta.dongle_static_pub_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid dongle_static_pub_hex length"))?;

    if let Some(mut legacy_hex) = raw.host_static_secret_hex {
        let secret_bytes = hex::decode(legacy_hex.trim())
            .context("Invalid legacy host_static_secret_hex")?;
        legacy_hex.zeroize();
        let host_secret: [u8; 32] = secret_bytes
            .try_into()
            .map_err(|_| anyhow!("Invalid legacy host_static_secret_hex length"))?;
        // Migrate secret into OS keyring and strip plaintext from disk immediately.
        meta.secret_storage = store.backend_name().to_string();
        store.set_secret(&meta.secret_key_id, &host_secret)?;
        let clean_json = serde_json::to_string_pretty(&meta)?;
        atomic_write_private(path, clean_json.as_bytes())?;
        return Ok(LoadedPairing {
            meta,
            host_secret,
            dongle_pub,
        });
    }

    let host_secret = store
        .get_secret(&meta.secret_key_id)?
        .ok_or_else(|| {
            anyhow!(
                "Host pairing secret '{}' missing from {} (re-run `companion-bridge pair`)",
                meta.secret_key_id,
                store.backend_name()
            )
        })?;

    Ok(LoadedPairing {
        meta,
        host_secret,
        dongle_pub,
    })
}
