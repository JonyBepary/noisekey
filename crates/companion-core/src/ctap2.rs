//! CTAP 2.1 ClientPIN (PinUvAuthProtocol V2), CredentialManagement (`credMgmt`),
//! and AuthenticatorConfig (`alwaysUv`) client over raw CTAP2 CBOR transport.

use std::future::Future;

use aes::Aes256;
use anyhow::{Result, anyhow, bail};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::PublicKey;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sk_cbor::{Value, cbor_bytes, cbor_int, cbor_map, cbor_map_options, cbor_text};
use zeroize::Zeroize;

/// Bridges `rand_core 0.6` `OsRng` to `p256 0.14`'s `rand_core 0.10` `CryptoRng`.
struct OsRngAdapter;

impl p256::elliptic_curve::rand_core::TryRng for OsRngAdapter {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        Ok(OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        Ok(OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl p256::elliptic_curve::rand_core::TryCryptoRng for OsRngAdapter {}

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// CTAP2 command bytes.
pub const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;
pub const CTAP2_CMD_CRED_MGMT: u8 = 0x0A;
pub const CTAP2_CMD_AUTHNR_CFG: u8 = 0x0D;

/// CTAP2 PIN/UV permission bits.
pub const PERM_CM: u64 = 0x04;
pub const PERM_ACFG: u64 = 0x20;

/// PIN status summary from ClientPIN `getPinRetries` + `AuthenticatorGetInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinStatusInfo {
    pub pin_set: bool,
    pub pin_retries: Option<u64>,
    pub power_cycle_required: bool,
    pub always_uv: bool,
    pub min_pin_length: Option<u64>,
}

/// One discoverable passkey returned by CTAP2 `CredentialManagement`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverablePasskey {
    pub rp_id: String,
    pub rp_id_hash_hex: String,
    pub cred_id_hex: String,
    pub user_id_hex: String,
    pub user_name: String,
    pub user_display_name: String,
    pub cred_protect: Option<u64>,
    #[serde(default)]
    pub alg: Option<i64>,
}

impl DiscoverablePasskey {
    pub fn alg_label(&self) -> &'static str {
        match self.alg {
            Some(-7) => "ES256",
            Some(-8) => "Ed25519",
            Some(-35) => "ES384",
            Some(-48) => "ML-DSA-44",
            Some(_) => "COSE",
            None => "ES256",
        }
    }

    pub fn cred_protect_label(&self) -> &'static str {
        match self.cred_protect {
            Some(1) => "credProtect: UV Optional",
            Some(2) => "credProtect: UV w/ List",
            Some(3) => "credProtect: UV Required",
            _ => "credProtect: Default",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyInventory {
    pub existing_resident_creds: u64,
    pub max_remaining_creds: u64,
    pub passkeys: Vec<DiscoverablePasskey>,
}

fn ctap2_status_name(code: u8) -> &'static str {
    match code {
        0x00 => "CTAP2_OK",
        0x01 => "CTAP1_ERR_INVALID_COMMAND",
        0x02 => "CTAP1_ERR_INVALID_PARAMETER",
        0x14 => "CTAP2_ERR_INVALID_CREDENTIAL",
        0x2E => "CTAP2_ERR_NO_CREDENTIALS",
        0x31 => "CTAP2_ERR_PIN_INVALID",
        0x32 => "CTAP2_ERR_PIN_BLOCKED",
        0x33 => "CTAP2_ERR_PIN_AUTH_INVALID",
        0x34 => "CTAP2_ERR_PIN_AUTH_BLOCKED",
        0x35 => "CTAP2_ERR_PIN_NOT_SET",
        0x36 => "CTAP2_ERR_PIN_REQUIRED",
        0x37 => "CTAP2_ERR_PIN_POLICY_VIOLATION",
        0x38 => "CTAP2_ERR_PIN_TOKEN_EXPIRED",
        0x3A => "CTAP2_ERR_NOT_ALLOWED",
        0x3B => "CTAP2_ERR_PIN_AUTH_BLOCKED_OR_INVALID",
        _ => "CTAP2_ERR_OTHER",
    }
}

fn encode_cbor_cmd(cmd: u8, map: Value) -> Result<Vec<u8>> {
    let mut out = vec![cmd];
    sk_cbor::write(map, &mut out).map_err(|_| anyhow!("Failed to encode CTAP2 CBOR"))?;
    Ok(out)
}

fn decode_cbor_resp(resp: &[u8]) -> Result<Option<Value>> {
    let &status = resp
        .first()
        .ok_or_else(|| anyhow!("Empty CTAP2 response"))?;
    if status != 0x00 {
        bail!(
            "CTAP2 error 0x{:02x} ({})",
            status,
            ctap2_status_name(status)
        );
    }
    if resp.len() == 1 {
        return Ok(None);
    }
    let val = sk_cbor::read(&resp[1..]).map_err(|_| anyhow!("Invalid CTAP2 CBOR response"))?;
    Ok(Some(val))
}

fn map_get_uint(val: &Value, key: u64) -> Option<u64> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_unsigned() == Some(key) {
            return v.extract_unsigned();
        }
    }
    None
}

fn map_get_bool(val: &Value, key: u64) -> Option<bool> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_unsigned() == Some(key) {
            return v.extract_bool();
        }
    }
    None
}

fn map_get_bytes(val: &Value, key: u64) -> Option<Vec<u8>> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_unsigned() == Some(key) {
            return v.extract_byte_string();
        }
    }
    None
}

fn map_get_val(val: &Value, key: u64) -> Option<Value> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_unsigned() == Some(key) {
            return Some(v);
        }
    }
    None
}

fn map_get_text_by_str(val: &Value, key: &str) -> Option<String> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_text_string().as_deref() == Some(key) {
            return v.extract_text_string();
        }
    }
    None
}

fn map_get_bytes_by_str(val: &Value, key: &str) -> Option<Vec<u8>> {
    let entries = val.clone().extract_map()?;
    for (k, v) in entries {
        if k.extract_text_string().as_deref() == Some(key) {
            return v.extract_byte_string();
        }
    }
    None
}

/// Parses `clientPin`, `alwaysUv`, and `minPinLength` from raw `AuthenticatorGetInfo` response bytes.
pub fn parse_get_info_security(get_info_resp: &[u8]) -> Result<(bool, bool, Option<u64>)> {
    let val = decode_cbor_resp(get_info_resp)?
        .ok_or_else(|| anyhow!("GetInfo returned empty CBOR payload"))?;
    let mut pin_set = false;
    let mut always_uv = false;
    if let Some(opts) = map_get_val(&val, 4)
        && let Some(entries) = opts.extract_map()
    {
        for (k, v) in entries {
            match k.extract_text_string().as_deref() {
                Some("clientPin") => pin_set = v.extract_bool().unwrap_or(false),
                Some("alwaysUv") => always_uv = v.extract_bool().unwrap_or(false),
                _ => {}
            }
        }
    }
    let min_pin_length = map_get_uint(&val, 0x0D);
    Ok((pin_set, always_uv, min_pin_length))
}

struct SharedSecretV2 {
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl Drop for SharedSecretV2 {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        self.aes_key.zeroize();
    }
}

impl SharedSecretV2 {
    fn derive(shared_x: &[u8; 32]) -> Self {
        let salt = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared_x);
        let mut hmac_key = [0u8; 32];
        let mut aes_key = [0u8; 32];
        hk.expand(b"CTAP2 HMAC key", &mut hmac_key)
            .expect("HKDF expand hmac");
        hk.expand(b"CTAP2 AES key", &mut aes_key)
            .expect("HKDF expand aes");
        Self { hmac_key, aes_key }
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.is_empty() || plaintext.len() % 16 != 0 {
            bail!("PIN protocol plaintext must be a non-empty multiple of 16 bytes");
        }
        let mut iv = [0u8; 16];
        OsRng.fill_bytes(&mut iv);
        let mut buf = plaintext.to_vec();
        let mut enc = Aes256CbcEnc::new_from_slices(&self.aes_key, &iv)
            .map_err(|_| anyhow!("AES-256-CBC init failed"))?;
        for chunk in buf.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().expect("16-byte AES block");
            enc.encrypt_block(block.into());
        }
        let mut out = Vec::with_capacity(16 + buf.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 32 || (ciphertext.len() - 16) % 16 != 0 {
            bail!("Invalid PIN protocol ciphertext length");
        }
        let iv = &ciphertext[..16];
        let mut buf = ciphertext[16..].to_vec();
        let mut dec = Aes256CbcDec::new_from_slices(&self.aes_key, iv)
            .map_err(|_| anyhow!("AES-256-CBC init failed"))?;
        for chunk in buf.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().expect("16-byte AES block");
            dec.decrypt_block(block.into());
        }
        Ok(buf)
    }

    fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        hmac_sha256(&self.hmac_key, msg)
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn pad_pin_64(pin: &str) -> Result<[u8; 64]> {
    let bytes = pin.as_bytes();
    if bytes.len() < 4 || bytes.len() > 63 {
        bail!("PIN must be between 4 and 63 UTF-8 bytes");
    }
    let mut padded = [0u8; 64];
    padded[..bytes.len()].copy_from_slice(bytes);
    Ok(padded)
}

fn pin_hash_16(pin: &str) -> [u8; 16] {
    let d = Sha256::digest(pin.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn encode_p256_cose_key(pub_key: &PublicKey) -> Value {
    let pt = pub_key.to_sec1_point(false);
    let x = pt.x().expect("P-256 x").as_slice().to_vec();
    let y = pt.y().expect("P-256 y").as_slice().to_vec();
    cbor_map! {
        1 => 2,          // kty: EC2
        3 => -25,        // alg: ECDH-ES+HKDF-256
        -1 => 1,         // crv: P-256
        -2 => cbor_bytes!(x),
        -3 => cbor_bytes!(y),
    }
}

fn decode_p256_cose_key(cose: &Value) -> Result<PublicKey> {
    let entries = cose
        .clone()
        .extract_map()
        .ok_or_else(|| anyhow!("COSE key is not a CBOR map"))?;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    for (k, v) in entries {
        match k.extract_integer() {
            Some(-2) => x = v.extract_byte_string(),
            Some(-3) => y = v.extract_byte_string(),
            _ => {}
        }
    }
    let x = x.ok_or_else(|| anyhow!("Missing COSE -2 (x)"))?;
    let y = y.ok_or_else(|| anyhow!("Missing COSE -3 (y)"))?;
    if x.len() != 32 || y.len() != 32 {
        bail!("Invalid P-256 coordinate length");
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| anyhow!("Authenticator COSE key is not a valid P-256 point"))
}

async fn establish_shared_secret<F, Fut>(send_ctap2: &mut F) -> Result<(Value, SharedSecretV2)>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let req = encode_cbor_cmd(
        CTAP2_CMD_CLIENT_PIN,
        cbor_map! {
            1 => 2, // pinUvAuthProtocol = 2
            2 => 2, // subCommand = getKeyAgreement (0x02)
        },
    )?;
    let resp = send_ctap2(req).await?;
    let val = decode_cbor_resp(&resp)?
        .ok_or_else(|| anyhow!("getKeyAgreement returned empty response"))?;
    let auth_cose =
        map_get_val(&val, 1).ok_or_else(|| anyhow!("Missing keyAgreement in response"))?;
    let auth_pub = decode_p256_cose_key(&auth_cose)?;

    let eph = EphemeralSecret::generate_from_rng(&mut OsRngAdapter);
    let our_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&auth_pub);
    let mut shared_x = [0u8; 32];
    shared_x.copy_from_slice(shared.raw_secret_bytes().as_slice());
    let ss = SharedSecretV2::derive(&shared_x);
    shared_x.zeroize();

    Ok((encode_p256_cose_key(&our_pub), ss))
}

/// Fetches PIN status (`pin_set`, `pin_retries`, `power_cycle_required`, `always_uv`, `min_pin_length`).
pub async fn get_pin_status<F, Fut>(mut send_ctap2: F) -> Result<PinStatusInfo>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let get_info = send_ctap2(vec![0x04]).await?;
    let (pin_set, always_uv, min_pin_length) = parse_get_info_security(&get_info)?;
    if !pin_set {
        return Ok(PinStatusInfo {
            pin_set: false,
            pin_retries: None,
            power_cycle_required: false,
            always_uv,
            min_pin_length,
        });
    }
    let req = encode_cbor_cmd(
        CTAP2_CMD_CLIENT_PIN,
        cbor_map! {
            1 => 2, // pinUvAuthProtocol = 2
            2 => 1, // subCommand = getPinRetries (0x01)
        },
    )?;
    let resp = send_ctap2(req).await?;
    let val = decode_cbor_resp(&resp)?
        .ok_or_else(|| anyhow!("getPinRetries returned empty response"))?;
    Ok(PinStatusInfo {
        pin_set: true,
        pin_retries: map_get_uint(&val, 3),
        power_cycle_required: map_get_bool(&val, 4).unwrap_or(false),
        always_uv,
        min_pin_length,
    })
}

/// Sets an initial FIDO2 PIN on an authenticator that has no PIN set yet.
pub async fn set_pin<F, Fut>(mut send_ctap2: F, new_pin: &str) -> Result<()>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut padded = pad_pin_64(new_pin)?;
    let (our_cose, ss) = establish_shared_secret(&mut send_ctap2).await?;
    let new_pin_enc = ss.encrypt(&padded)?;
    padded.zeroize();
    let pin_uv_auth_param = ss.authenticate(&new_pin_enc);

    let req = encode_cbor_cmd(
        CTAP2_CMD_CLIENT_PIN,
        cbor_map! {
            1 => 2, // pinUvAuthProtocol = 2
            2 => 3, // subCommand = setPIN (0x03)
            3 => our_cose,
            4 => cbor_bytes!(pin_uv_auth_param),
            5 => cbor_bytes!(new_pin_enc),
        },
    )?;
    let resp = send_ctap2(req).await?;
    decode_cbor_resp(&resp)?;
    Ok(())
}

/// Changes an existing FIDO2 PIN.
pub async fn change_pin<F, Fut>(mut send_ctap2: F, old_pin: &str, new_pin: &str) -> Result<()>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut padded_new = pad_pin_64(new_pin)?;
    let mut old_hash = pin_hash_16(old_pin);
    let (our_cose, ss) = establish_shared_secret(&mut send_ctap2).await?;
    let new_pin_enc = ss.encrypt(&padded_new)?;
    let pin_hash_enc = ss.encrypt(&old_hash)?;
    padded_new.zeroize();
    old_hash.zeroize();

    let mut auth_msg = Vec::with_capacity(new_pin_enc.len() + pin_hash_enc.len());
    auth_msg.extend_from_slice(&new_pin_enc);
    auth_msg.extend_from_slice(&pin_hash_enc);
    let pin_uv_auth_param = ss.authenticate(&auth_msg);

    let req = encode_cbor_cmd(
        CTAP2_CMD_CLIENT_PIN,
        cbor_map! {
            1 => 2, // pinUvAuthProtocol = 2
            2 => 4, // subCommand = changePIN (0x04)
            3 => our_cose,
            4 => cbor_bytes!(pin_uv_auth_param),
            5 => cbor_bytes!(new_pin_enc),
            6 => cbor_bytes!(pin_hash_enc),
        },
    )?;
    let resp = send_ctap2(req).await?;
    decode_cbor_resp(&resp)?;
    Ok(())
}

/// Obtains a decrypted 32-byte `pinUvAuthToken` with the requested CTAP 2.1 `permissions`.
pub async fn get_pin_uv_auth_token<F, Fut>(
    send_ctap2: &mut F,
    pin: &str,
    permissions: u64,
) -> Result<[u8; 32]>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut ph = pin_hash_16(pin);
    let (our_cose, ss) = establish_shared_secret(send_ctap2).await?;
    let pin_hash_enc = ss.encrypt(&ph)?;
    ph.zeroize();

    let req = encode_cbor_cmd(
        CTAP2_CMD_CLIENT_PIN,
        cbor_map! {
            1 => 2, // pinUvAuthProtocol = 2
            2 => 9, // subCommand = getPinUvAuthTokenUsingPinWithPermissions (0x09)
            3 => our_cose,
            6 => cbor_bytes!(pin_hash_enc),
            9 => cbor_int!(permissions as i64),
        },
    )?;
    let resp = send_ctap2(req).await?;
    let val = decode_cbor_resp(&resp)?
        .ok_or_else(|| anyhow!("getPinUvAuthToken returned empty response"))?;
    let enc_tok =
        map_get_bytes(&val, 2).ok_or_else(|| anyhow!("Missing pinUvAuthToken in response"))?;
    let mut dec = ss.decrypt(&enc_tok)?;
    if dec.len() < 32 {
        dec.zeroize();
        bail!("Decrypted pinUvAuthToken shorter than 32 bytes");
    }
    let mut token = [0u8; 32];
    token.copy_from_slice(&dec[..32]);
    dec.zeroize();
    Ok(token)
}

/// Toggles `alwaysUv` via CTAP 2.1 `AuthenticatorConfig` (`0x0D` subCommand `0x03`).
pub async fn toggle_always_uv<F, Fut>(mut send_ctap2: F, pin: &str) -> Result<bool>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut token = get_pin_uv_auth_token(&mut send_ctap2, pin, PERM_ACFG).await?;
    let mut auth_msg = Vec::with_capacity(34);
    auth_msg.extend_from_slice(&[0xFFu8; 32]);
    auth_msg.push(CTAP2_CMD_AUTHNR_CFG);
    auth_msg.push(0x03); // toggleAlwaysUv
    let pin_uv_auth_param = hmac_sha256(&token, &auth_msg);
    token.zeroize();

    let req = encode_cbor_cmd(
        CTAP2_CMD_AUTHNR_CFG,
        cbor_map! {
            1 => 3, // subCommand = toggleAlwaysUv (0x03)
            3 => 2, // pinUvAuthProtocol = 2
            4 => cbor_bytes!(pin_uv_auth_param),
        },
    )?;
    let resp = send_ctap2(req).await?;
    decode_cbor_resp(&resp)?;

    // Read updated alwaysUv state from GetInfo.
    let info = send_ctap2(vec![0x04]).await?;
    let (_, always_uv, _) = parse_get_info_security(&info)?;
    Ok(always_uv)
}

/// Lists all discoverable passkeys stored on the authenticator via CTAP 2.1 `CredentialManagement`.
pub async fn list_discoverable_passkeys<F, Fut>(
    mut send_ctap2: F,
    pin: &str,
) -> Result<PasskeyInventory>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut token = get_pin_uv_auth_token(&mut send_ctap2, pin, PERM_CM).await?;

    // 1. getCredsMetadata (0x01)
    let meta_auth = hmac_sha256(&token, &[0x01]);
    let meta_req = encode_cbor_cmd(
        CTAP2_CMD_CRED_MGMT,
        cbor_map! {
            1 => 1,
            3 => 2,
            4 => cbor_bytes!(meta_auth),
        },
    )?;
    let meta_val = decode_cbor_resp(&send_ctap2(meta_req).await?)?
        .ok_or_else(|| anyhow!("getCredsMetadata returned empty response"))?;
    let existing = map_get_uint(&meta_val, 1).unwrap_or(0);
    let max_remaining = map_get_uint(&meta_val, 2).unwrap_or(0);
    if existing == 0 {
        token.zeroize();
        return Ok(PasskeyInventory {
            existing_resident_creds: 0,
            max_remaining_creds: max_remaining,
            passkeys: Vec::new(),
        });
    }

    // 2. enumerateRPsBegin (0x02) + enumerateRPsGetNextRP (0x03)
    let mut rps: Vec<(String, Vec<u8>)> = Vec::new();
    let rp_auth = hmac_sha256(&token, &[0x02]);
    let rp_begin_req = encode_cbor_cmd(
        CTAP2_CMD_CRED_MGMT,
        cbor_map! {
            1 => 2,
            3 => 2,
            4 => cbor_bytes!(rp_auth),
        },
    )?;
    let rp_first_raw = send_ctap2(rp_begin_req).await?;
    if rp_first_raw.first() == Some(&0x2E) {
        token.zeroize();
        return Ok(PasskeyInventory {
            existing_resident_creds: existing,
            max_remaining_creds: max_remaining,
            passkeys: Vec::new(),
        });
    }
    let rp_first = decode_cbor_resp(&rp_first_raw)?
        .ok_or_else(|| anyhow!("enumerateRPsBegin returned empty response"))?;
    let total_rps = map_get_uint(&rp_first, 5).unwrap_or(1);
    if let Some((id, hash)) = extract_rp_entry(&rp_first) {
        rps.push((id, hash));
    }
    for _ in 1..total_rps {
        let next_req = encode_cbor_cmd(CTAP2_CMD_CRED_MGMT, cbor_map! { 1 => 3 })?;
        if let Some(val) = decode_cbor_resp(&send_ctap2(next_req).await?)?
            && let Some((id, hash)) = extract_rp_entry(&val)
        {
            rps.push((id, hash));
        }
    }

    // 3. For each RP: enumerateCredentialsBegin (0x04) + enumerateCredentialsGetNextCredential (0x05)
    let mut passkeys = Vec::new();
    for (rp_id, rp_id_hash) in rps {
        let sub_params = cbor_map! {
            1 => cbor_bytes!(rp_id_hash.clone()),
        };
        let mut sub_bytes = Vec::new();
        sk_cbor::write(sub_params.clone(), &mut sub_bytes)
            .map_err(|_| anyhow!("CBOR encode sub_params"))?;
        let mut auth_msg = Vec::with_capacity(1 + sub_bytes.len());
        auth_msg.push(0x04);
        auth_msg.extend_from_slice(&sub_bytes);
        let cred_auth = hmac_sha256(&token, &auth_msg);

        let begin_req = encode_cbor_cmd(
            CTAP2_CMD_CRED_MGMT,
            cbor_map! {
                1 => 4,
                2 => sub_params,
                3 => 2,
                4 => cbor_bytes!(cred_auth),
            },
        )?;
        let first_val = decode_cbor_resp(&send_ctap2(begin_req).await?)?
            .ok_or_else(|| anyhow!("enumerateCredentialsBegin returned empty response"))?;
        let total_creds = map_get_uint(&first_val, 9).unwrap_or(1);
        if let Some(pk) = extract_cred_entry(&rp_id, &rp_id_hash, &first_val) {
            passkeys.push(pk);
        }
        for _ in 1..total_creds {
            let next_req = encode_cbor_cmd(CTAP2_CMD_CRED_MGMT, cbor_map! { 1 => 5 })?;
            if let Some(val) = decode_cbor_resp(&send_ctap2(next_req).await?)?
                && let Some(pk) = extract_cred_entry(&rp_id, &rp_id_hash, &val)
            {
                passkeys.push(pk);
            }
        }
    }

    token.zeroize();
    Ok(PasskeyInventory {
        existing_resident_creds: existing,
        max_remaining_creds: max_remaining,
        passkeys,
    })
}

fn extract_rp_entry(val: &Value) -> Option<(String, Vec<u8>)> {
    let rp_map = map_get_val(val, 3)?;
    let rp_id = map_get_text_by_str(&rp_map, "id")?;
    let rp_id_hash = map_get_bytes(val, 4)?;
    Some((rp_id, rp_id_hash))
}

fn extract_cred_entry(
    rp_id: &str,
    rp_id_hash: &[u8],
    val: &Value,
) -> Option<DiscoverablePasskey> {
    let user_map = map_get_val(val, 6)?;
    let user_id = map_get_bytes_by_str(&user_map, "id").unwrap_or_default();
    let user_name = map_get_text_by_str(&user_map, "name").unwrap_or_default();
    let user_display_name = map_get_text_by_str(&user_map, "displayName").unwrap_or_default();
    let cred_desc = map_get_val(val, 7)?;
    let cred_id = map_get_bytes_by_str(&cred_desc, "id")?;
    let alg = map_get_val(val, 8).and_then(|pub_key| {
        pub_key
            .extract_map()?
            .into_iter()
            .find_map(|(k, v)| (k.extract_integer() == Some(3)).then(|| v.extract_integer())?)
    });
    let cred_protect = map_get_uint(val, 10);
    Some(DiscoverablePasskey {
        rp_id: rp_id.to_string(),
        rp_id_hash_hex: hex::encode(rp_id_hash),
        cred_id_hex: hex::encode(cred_id),
        user_id_hex: hex::encode(user_id),
        user_name,
        user_display_name,
        cred_protect,
        alg,
    })
}

/// Deletes a discoverable passkey by its credential ID via CTAP 2.1 `CredentialManagement` (`0x06`).
pub async fn delete_discoverable_passkey<F, Fut>(
    mut send_ctap2: F,
    pin: &str,
    cred_id: &[u8],
) -> Result<()>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    let mut token = get_pin_uv_auth_token(&mut send_ctap2, pin, PERM_CM).await?;
    let cred_desc = cbor_map_options! {
        "id" => Some(cbor_bytes!(cred_id.to_vec())),
        "type" => Some(cbor_text!("public-key")),
    };
    let sub_params = cbor_map! {
        2 => cred_desc,
    };
    let mut sub_bytes = Vec::new();
    sk_cbor::write(sub_params.clone(), &mut sub_bytes)
        .map_err(|_| anyhow!("CBOR encode delete sub_params"))?;
    let mut auth_msg = Vec::with_capacity(1 + sub_bytes.len());
    auth_msg.push(0x06);
    auth_msg.extend_from_slice(&sub_bytes);
    let pin_uv_auth_param = hmac_sha256(&token, &auth_msg);
    token.zeroize();

    let req = encode_cbor_cmd(
        CTAP2_CMD_CRED_MGMT,
        cbor_map! {
            1 => 6,
            2 => sub_params,
            3 => 2,
            4 => cbor_bytes!(pin_uv_auth_param),
        },
    )?;
    let resp = send_ctap2(req).await?;
    decode_cbor_resp(&resp)?;
    Ok(())
}
