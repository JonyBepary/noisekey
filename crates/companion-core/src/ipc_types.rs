//! Canonical IPC protocol types shared between `opensk-bled` (daemon) and `companion-bridge` / GUI.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Shared frame limit for both directions, before allocating a receive buffer.
pub fn check_frame_len(len: usize) -> anyhow::Result<()> {
    anyhow::ensure!((1..=1024 * 1024).contains(&len), "Invalid IPC frame length: {len}");
    Ok(())
}

/// Returns the default per-user Unix socket path (`$XDG_RUNTIME_DIR/opensk-ble.sock`).
pub fn default_socket_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("opensk-ble.sock");
    }
    PathBuf::from(format!("/tmp/opensk-ble-{}.sock", unsafe {
        libc_uid_fallback()
    }))
}

unsafe fn libc_uid_fallback() -> u32 {
    #[cfg(unix)]
    {
        // Avoid adding libc just for getuid if not needed; fall back to env UID.
        std::env::var("UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1000)
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Privilege tier enforced by `opensk-bled` on every IPC call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeTier {
    /// Read-only metadata (no user prompt required).
    Tier0ReadOnly,
    /// Sensitive signing, secret, or mutation operation (approval / OS-auth gated).
    Tier1Privileged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    // --- Tier 0 (Read-Only) ---
    Status,
    DongleInfo,
    PinStatus,
    OathList,
    PqAlgs,
    AuditLog { limit: usize },
    // --- Tier 1 (Privileged / Approval-Gated) ---
    Ctap2Cbor { cbor_hex: String },
    PinSet { new_pin: String },
    PinChange { old_pin: String, new_pin: String },
    ToggleAlwaysUv { pin: String },
    PasskeyList { pin: String },
    PasskeyDelete { pin: String, cred_id_hex: String },
    OathAdd {
        name: String,
        secret_hex: String,
        digits: u8,
        sha256: bool,
    },
    OathDelete { name: String },
    OathCode { name: String, period: u64 },
    BackupExport,
    BackupImport { envelope_hex: String },
    SetRecoverySeed { master_seed_hex: String },
    ArmSpake2 { code: String },
    PqMakeCredential { rp_id: String },
    PqGetAssertion {
        rp_id: String,
        cred_id_hex: String,
        client_data_hash_hex: String,
    },
}

impl IpcRequest {
    pub fn tier(&self) -> PrivilegeTier {
        match self {
            IpcRequest::Status
            | IpcRequest::DongleInfo
            | IpcRequest::PinStatus
            | IpcRequest::OathList
            | IpcRequest::PqAlgs
            | IpcRequest::AuditLog { .. } => PrivilegeTier::Tier0ReadOnly,
            IpcRequest::Ctap2Cbor { cbor_hex } => {
                // CTAP2 GetInfo (0x04) and Selection (0x0B) are read-only discovery ops.
                if let Ok(bytes) = hex::decode(cbor_hex)
                    && matches!(bytes.first().copied(), Some(0x04 | 0x0B))
                {
                    PrivilegeTier::Tier0ReadOnly
                } else {
                    PrivilegeTier::Tier1Privileged
                }
            }
            _ => PrivilegeTier::Tier1Privileged,
        }
    }

    pub fn summary_label(&self) -> String {
        match self {
            IpcRequest::Status => "Status".into(),
            IpcRequest::DongleInfo => "DongleInfo".into(),
            IpcRequest::PinStatus => "PinStatus".into(),
            IpcRequest::OathList => "OathList".into(),
            IpcRequest::PqAlgs => "PqAlgs".into(),
            IpcRequest::AuditLog { .. } => "AuditLog".into(),
            IpcRequest::Ctap2Cbor { .. } => "CTAP2 Command".into(),
            IpcRequest::PinSet { .. } => "Set FIDO2 PIN".into(),
            IpcRequest::PinChange { .. } => "Change FIDO2 PIN".into(),
            IpcRequest::ToggleAlwaysUv { .. } => "Toggle alwaysUv Policy".into(),
            IpcRequest::PasskeyList { .. } => "List Discoverable Passkeys".into(),
            IpcRequest::PasskeyDelete { .. } => "Delete Discoverable Passkey".into(),
            IpcRequest::OathAdd { name, .. } => format!("Add OATH account '{name}'"),
            IpcRequest::OathDelete { name } => format!("Delete OATH account '{name}'"),
            IpcRequest::OathCode { name, .. } => format!("Compute OATH code for '{name}'"),
            IpcRequest::BackupExport => "Export Tier-2 AEAD Backup".into(),
            IpcRequest::BackupImport { .. } => "Import Tier-2 AEAD Backup".into(),
            IpcRequest::SetRecoverySeed { .. } => "Provision BIP39 Master Recovery Seed".into(),
            IpcRequest::ArmSpake2 { .. } => "Arm Single-Use BLE SPAKE2+ Verifier".into(),
            IpcRequest::PqMakeCredential { rp_id } => {
                format!("Create ML-DSA-44 (-48) Credential for '{rp_id}'")
            }
            IpcRequest::PqGetAssertion { rp_id, .. } => {
                format!("Sign ML-DSA-44 (-48) Assertion for '{rp_id}'")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub ble_connected: bool,
    pub dongle_ble_addr: String,
    pub dongle_did_hex: Option<String>,
    pub idle_release_secs: u64,
    pub secret_storage: String,
    pub uhid_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub peer_pid: u32,
    pub peer_exe: String,
    pub op: String,
    pub tier: PrivilegeTier,
    pub approved: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { data: serde_json::Value },
    Denied { reason: String },
    Error { message: String },
}

#[test]
fn frame_bounds_apply_to_requests_and_replies() {
    assert!(check_frame_len(0).is_err());
    assert!(check_frame_len(1024 * 1024).is_ok());
    assert!(check_frame_len(1024 * 1024 + 1).is_err());
}
