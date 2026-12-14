//! Deterministic BIP39-recoverable credential ID codec.
//! Layout (48 bytes):
//!   [0]      version = 0x01
//!   [1]      alg_id  (0x01 = ES256, 0x02 = Ed25519, 0x03 = ML-DSA-44 / COSE -48)
//!   [2..18]  16-byte random nonce (HKDF salt for deterministic key derivation)
//!   [18..20] flags (bit 0: credProtect uvRequired, bit 1: hmac-secret enabled)
//!   [20..32] 12-byte truncated rp_id_hash binding
//!   [32..48] 16-byte HMAC-SHA256 authentication tag over bytes [0..32] || rp_id_hash

use crate::pin_fsm::ct_eq_16;

pub const CRED_ID_VERSION: u8 = 0x01;
pub const CRED_ID_LEN: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredAlg {
    Es256,
    Ed25519,
    MlDsa44,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredIdParts {
    pub alg: CredAlg,
    pub nonce: [u8; 16],
    pub flags: u16,
    pub rp_id_prefix: [u8; 12],
    pub mac: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredIdError {
    BadLength,
    UnsupportedVersion,
    UnsupportedAlg,
    RpMismatch,
    InvalidMac,
}

pub fn alg_to_byte(alg: CredAlg) -> u8 {
    match alg {
        CredAlg::Es256 => 0x01,
        CredAlg::Ed25519 => 0x02,
        CredAlg::MlDsa44 => 0x03,
    }
}

pub fn byte_to_alg(b: u8) -> Result<CredAlg, CredIdError> {
    match b {
        0x01 => Ok(CredAlg::Es256),
        0x02 => Ok(CredAlg::Ed25519),
        0x03 => Ok(CredAlg::MlDsa44),
        _ => Err(CredIdError::UnsupportedAlg),
    }
}

pub fn encode_cred_id(parts: &CredIdParts) -> [u8; CRED_ID_LEN] {
    let mut out = [0u8; CRED_ID_LEN];
    out[0] = CRED_ID_VERSION;
    out[1] = alg_to_byte(parts.alg);

    let mut i = 0;
    while i < 16 {
        out[2 + i] = parts.nonce[i];
        i += 1;
    }

    out[18] = (parts.flags >> 8) as u8;
    out[19] = (parts.flags & 0xFF) as u8;

    let mut j = 0;
    while j < 12 {
        out[20 + j] = parts.rp_id_prefix[j];
        j += 1;
    }

    let mut k = 0;
    while k < 16 {
        out[32 + k] = parts.mac[k];
        k += 1;
    }
    out
}

pub fn decode_and_verify_cred_id(
    raw: &[u8],
    expected_rp_prefix: &[u8; 12],
    expected_mac: &[u8; 16],
) -> Result<CredIdParts, CredIdError> {
    if raw.len() != CRED_ID_LEN {
        return Err(CredIdError::BadLength);
    }
    if raw[0] != CRED_ID_VERSION {
        return Err(CredIdError::UnsupportedVersion);
    }
    let alg = byte_to_alg(raw[1])?;

    let mut nonce = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        nonce[i] = raw[2 + i];
        i += 1;
    }

    let flags = ((raw[18] as u16) << 8) | (raw[19] as u16);

    let mut rp_id_prefix = [0u8; 12];
    let mut rp_diff: u8 = 0;
    let mut j = 0;
    while j < 12 {
        rp_id_prefix[j] = raw[20 + j];
        rp_diff |= rp_id_prefix[j] ^ expected_rp_prefix[j];
        j += 1;
    }
    if rp_diff != 0 {
        return Err(CredIdError::RpMismatch);
    }

    let mut mac = [0u8; 16];
    let mut k = 0;
    while k < 16 {
        mac[k] = raw[32 + k];
        k += 1;
    }
    if !ct_eq_16(&mac, expected_mac) {
        return Err(CredIdError::InvalidMac);
    }

    Ok(CredIdParts {
        alg,
        nonce,
        flags,
        rp_id_prefix,
        mac,
    })
}
