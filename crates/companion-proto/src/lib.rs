#![no_std]

extern crate alloc;

pub mod pq;
pub mod spake2;

use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// BLE advertising name & custom GATT Service/Characteristic UUIDs.
pub const BLE_DEVICE_NAME: &str = "OpenSK-BLE";
pub const GATT_SERVICE_UUID_STR: &str = "4f534b00-6e67-424c-4500-000000000001";
pub const GATT_RX_CHAR_UUID_STR: &str = "4f534b01-6e67-424c-4500-000000000001";
pub const GATT_TX_CHAR_UUID_STR: &str = "4f534b02-6e67-424c-4500-000000000001";

/// Chunking constants: `[seq_u16_le | flags_u8 | payload]`.
pub const CHUNK_HEADER_LEN: usize = 3;
pub const CHUNK_FLAG_START: u8 = 0x01;
pub const CHUNK_FLAG_END: u8 = 0x02;
pub const MAX_REASSEMBLED_LEN: usize = 6144;

/// Outer BLE message types (byte 0 of reassembled message).
pub const MSG_NOISE_HANDSHAKE_1: u8 = 0x01;
pub const MSG_NOISE_HANDSHAKE_2: u8 = 0x02;
pub const MSG_NOISE_RPC: u8 = 0x03;
pub const MSG_ERROR: u8 = 0x04;
pub const MSG_SPAKE2_START: u8 = 0x11;
pub const MSG_SPAKE2_RESP: u8 = 0x12;
pub const MSG_SPAKE2_FINISH: u8 = 0x13;
pub const MSG_SPAKE2_OK: u8 = 0x14;

/// Outer BLE error codes.
pub const ERR_UNPAIRED: u8 = 0x01;
pub const ERR_AUTH_FAILED: u8 = 0x02;
pub const ERR_BAD_FRAME: u8 = 0x03;
pub const ERR_BUSY: u8 = 0x04;
pub const ERR_LOCKED: u8 = 0x05;

/// Encrypted RPC opcodes (byte 0 of decrypted Noise RPC payload).
pub const RPC_GET_INFO: u8 = 0x01;
pub const RPC_CTAP2_CBOR: u8 = 0x02;
pub const RPC_CTAP1_APDU: u8 = 0x03;
pub const RPC_OATH_OP: u8 = 0x06;
pub const RPC_BACKUP_EXPORT: u8 = 0x07;
pub const RPC_BACKUP_IMPORT: u8 = 0x08;
pub const RPC_SET_RECOVERY_SEED: u8 = 0x0B;
pub const RPC_PQ_OP: u8 = 0x0C;
pub const RPC_ARM_SPAKE2: u8 = 0x0D;

/// USB CTAPHID Vendor command bytes.
/// - `0x41`: One-time USB TOFU pairing: `[0x41 | host_x25519_pub(32)]` -> `[0x00 | dongle_pub(32) | ble_addr(6)]`
/// - `0x42`: Arm single-use BLE SPAKE2+ verifier: `[0x42 | w0(32) | L(32)]` -> `[0x00]`
/// - `0x43`: Provision BIP39-derived master recovery seed: `[0x43 | master_seed(32)]` -> `[0x00]`
pub const USB_VENDOR_CMD_PAIR_TOFU: u8 = 0x41;
pub const USB_VENDOR_CMD_ARM_SPAKE2: u8 = 0x42;
pub const USB_VENDOR_CMD_SET_SEED: u8 = 0x43;

/// Default custom AAGUID for OpenSK-BLE ("OSKBLENG" + v1).
pub const OPENSK_BLE_AAGUID: [u8; 16] = [
    0x4F, 0x53, 0x4B, 0x42, 0x4C, 0x45, 0x4E, 0x47,
    0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Multi-peer, SPAKE2+ TTL, and CoreBluetooth-safe BLE scan-response constants (v1.2).
pub const MAX_PAIRED_PEERS: usize = 4;
pub const SPAKE2_TTL_SECS: u64 = 300;
/// Bluetooth SIG test/dev company ID (0xFFFF) + magic "OK" + 4-byte device ID.
pub const BLE_MFG_COMPANY_ID: u16 = 0xFFFF;
pub const BLE_MFG_MAGIC: [u8; 2] = *b"OK";

/// Derives a stable 4-byte CoreBluetooth-safe device identifier from the 6-byte BLE address.
pub fn device_id4(ble_addr: &[u8; 6]) -> [u8; 4] {
    let h = sha256(ble_addr);
    [h[0], h[1], h[2], h[3]]
}

/// ML-KEM-768 wire sizes.
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

const HANDSHAKE_DOMAIN: &[u8] = b"OpenSK-BLE/Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256/v1";
const CONFIRM_MAGIC: &[u8] = b"OSK-BLE-OK";

/// Encodes a complete message into chunked BLE GATT frames (`[seq_u16_le | flags | payload]`).
pub fn chunk_message(msg: &[u8], max_att_payload: usize) -> Vec<Vec<u8>> {
    let payload_cap = max_att_payload.saturating_sub(CHUNK_HEADER_LEN).max(1);
    let mut chunks = Vec::new();
    if msg.is_empty() {
        let mut c = Vec::with_capacity(CHUNK_HEADER_LEN);
        c.extend_from_slice(&0u16.to_le_bytes());
        c.push(CHUNK_FLAG_START | CHUNK_FLAG_END);
        chunks.push(c);
        return chunks;
    }
    let total = msg.len().div_ceil(payload_cap);
    for (idx, slice) in msg.chunks(payload_cap).enumerate() {
        let mut flags = 0u8;
        if idx == 0 {
            flags |= CHUNK_FLAG_START;
        }
        if idx + 1 == total {
            flags |= CHUNK_FLAG_END;
        }
        let mut c = Vec::with_capacity(CHUNK_HEADER_LEN + slice.len());
        c.extend_from_slice(&(idx as u16).to_le_bytes());
        c.push(flags);
        c.extend_from_slice(slice);
        chunks.push(c);
    }
    chunks
}

/// Stateful reassembler for incoming BLE GATT chunks up to `MAX_REASSEMBLED_LEN`.
#[derive(Default)]
pub struct ChunkReassembler {
    buf: Vec<u8>,
    expected_seq: u16,
    active: bool,
}

impl ChunkReassembler {
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            expected_seq: 0,
            active: false,
        }
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.expected_seq = 0;
        self.active = false;
    }

    /// Feeds one BLE chunk. Returns `Ok(Some(message))` when `CHUNK_FLAG_END` completes a message.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        if chunk.len() < CHUNK_HEADER_LEN {
            self.reset();
            return Err(());
        }
        let seq = u16::from_le_bytes([chunk[0], chunk[1]]);
        let flags = chunk[2];
        let payload = &chunk[CHUNK_HEADER_LEN..];

        if (flags & CHUNK_FLAG_START) != 0 {
            if seq != 0 {
                self.reset();
                return Err(());
            }
            self.buf.clear();
            self.expected_seq = 0;
            self.active = true;
        } else if self.active && self.expected_seq > 0 && seq == self.expected_seq - 1 {
            // Tolerate duplicate BLE GATT notification delivery (e.g., BlueZ duplicate PropertiesChanged).
            return Ok(None);
        } else if !self.active || seq != self.expected_seq {
            self.reset();
            return Err(());
        }

        if self.buf.len().saturating_add(payload.len()) > MAX_REASSEMBLED_LEN {
            self.reset();
            return Err(());
        }
        self.buf.extend_from_slice(payload);
        self.expected_seq = self.expected_seq.wrapping_add(1);

        if (flags & CHUNK_FLAG_END) != 0 {
            let msg = core::mem::take(&mut self.buf);
            self.reset();
            Ok(Some(msg))
        } else {
            Ok(None)
        }
    }
}

/// Bidirectional ChaCha20-Poly1305 transport keys derived from Noise_XXhfs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
}

impl SessionKeys {
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ()> {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&self.tx_nonce.to_le_bytes());
        self.tx_nonce = self.tx_nonce.checked_add(1).ok_or(())?;
        aead_encrypt(&self.tx_key, &nonce, plaintext)
    }

    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&self.rx_nonce.to_le_bytes());
        self.rx_nonce = self.rx_nonce.checked_add(1).ok_or(())?;
        aead_decrypt(&self.rx_key, &nonce, ciphertext)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn aead_encrypt(key: &[u8; 32], nonce12: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, ()> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(Nonce::from_slice(nonce12), plaintext)
        .map_err(|_| ())
}

pub fn aead_decrypt(key: &[u8; 32], nonce12: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce12), ciphertext)
        .map_err(|_| ())
}

fn compute_transcript(
    i_eph_pub: &[u8; 32],
    r_eph_pub: &[u8; 32],
    i_stat_pub: &[u8; 32],
    r_stat_pub: &[u8; 32],
    pq_ek: &[u8],
    pq_ct: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(HANDSHAKE_DOMAIN);
    h.update(i_eph_pub);
    h.update(r_eph_pub);
    h.update(i_stat_pub);
    h.update(r_stat_pub);
    h.update(pq_ek);
    h.update(pq_ct);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn derive_hybrid_session(
    dh_ee: &[u8; 32],
    dh_es: &[u8; 32],
    dh_se: &[u8; 32],
    pq_ss: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_initiator: bool,
) -> SessionKeys {
    let mut ikm = [0u8; 128];
    ikm[0..32].copy_from_slice(dh_ee);
    ikm[32..64].copy_from_slice(dh_es);
    ikm[64..96].copy_from_slice(dh_se);
    ikm[96..128].copy_from_slice(pq_ss);

    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), &ikm);
    let mut k_i2r = [0u8; 32];
    let mut k_r2i = [0u8; 32];
    hk.expand(b"opensk-ble/noise-xxhfs/i2r", &mut k_i2r)
        .expect("32B expand");
    hk.expand(b"opensk-ble/noise-xxhfs/r2i", &mut k_r2i)
        .expect("32B expand");
    ikm.zeroize();

    if is_initiator {
        SessionKeys {
            tx_key: k_i2r,
            rx_key: k_r2i,
            tx_nonce: 0,
            rx_nonce: 0,
        }
    } else {
        SessionKeys {
            tx_key: k_r2i,
            rx_key: k_i2r,
            tx_nonce: 0,
            rx_nonce: 0,
        }
    }
}

/// Initiator (Companion Host/App) handshake state.
pub struct InitiatorHandshake {
    i_static: X25519Secret,
    i_eph: X25519Secret,
    pq_dk: <MlKem768 as KemCore>::DecapsulationKey,
    pq_ek_bytes: Vec<u8>,
    expected_responder_pub: [u8; 32],
}

impl InitiatorHandshake {
    /// Produces `MSG_NOISE_HANDSHAKE_1`: `[0x01 | i_eph_pub(32) | i_stat_pub(32) | pq_ek(1184)]`.
    pub fn start(
        initiator_static_bytes: [u8; 32],
        expected_responder_pub: [u8; 32],
        rng: &mut impl CryptoRngCore,
    ) -> (Self, Vec<u8>) {
        let i_static = X25519Secret::from(initiator_static_bytes);
        let i_stat_pub = X25519Pub::from(&i_static);

        let mut eph_bytes = [0u8; 32];
        rng.fill_bytes(&mut eph_bytes);
        let i_eph = X25519Secret::from(eph_bytes);
        let i_eph_pub = X25519Pub::from(&i_eph);

        let (pq_dk, pq_ek) = MlKem768::generate(rng);
        let pq_ek_bytes = pq_ek.as_bytes().as_slice().to_vec();

        let mut msg = Vec::with_capacity(1 + 32 + 32 + pq_ek_bytes.len());
        msg.push(MSG_NOISE_HANDSHAKE_1);
        msg.extend_from_slice(i_eph_pub.as_bytes());
        msg.extend_from_slice(i_stat_pub.as_bytes());
        msg.extend_from_slice(&pq_ek_bytes);

        (
            Self {
                i_static,
                i_eph,
                pq_dk,
                pq_ek_bytes,
                expected_responder_pub,
            },
            msg,
        )
    }

    /// Consumes `MSG_NOISE_HANDSHAKE_2`: `[0x02 | r_eph_pub(32) | r_stat_pub(32) | pq_ct(1088) | confirm_ct]`.
    pub fn finish(self, msg2: &[u8]) -> Result<SessionKeys, ()> {
        let min_len = 1 + 32 + 32 + MLKEM768_CT_LEN + CONFIRM_MAGIC.len() + 16;
        if msg2.len() < min_len || msg2[0] != MSG_NOISE_HANDSHAKE_2 {
            return Err(());
        }
        let r_eph_bytes: [u8; 32] = msg2[1..33].try_into().map_err(|_| ())?;
        let r_stat_bytes: [u8; 32] = msg2[33..65].try_into().map_err(|_| ())?;
        if !bool::from(r_stat_bytes.ct_eq(&self.expected_responder_pub)) {
            return Err(());
        }
        let pq_ct_slice = &msg2[65..65 + MLKEM768_CT_LEN];
        let confirm_ct = &msg2[65 + MLKEM768_CT_LEN..];

        let pq_ct = ml_kem::Ciphertext::<MlKem768>::try_from(pq_ct_slice).map_err(|_| ())?;
        let pq_ss_enc = self.pq_dk.decapsulate(&pq_ct).map_err(|_| ())?;
        let mut pq_ss = [0u8; 32];
        pq_ss.copy_from_slice(pq_ss_enc.as_slice());

        let i_eph_pub = X25519Pub::from(&self.i_eph);
        let i_stat_pub = X25519Pub::from(&self.i_static);
        let r_eph_pub = X25519Pub::from(r_eph_bytes);
        let r_stat_pub = X25519Pub::from(r_stat_bytes);

        let h = compute_transcript(
            i_eph_pub.as_bytes(),
            r_eph_pub.as_bytes(),
            i_stat_pub.as_bytes(),
            r_stat_pub.as_bytes(),
            &self.pq_ek_bytes,
            pq_ct_slice,
        );

        let dh_ee = self.i_eph.diffie_hellman(&r_eph_pub).to_bytes();
        let dh_es = self.i_eph.diffie_hellman(&r_stat_pub).to_bytes();
        let dh_se = self.i_static.diffie_hellman(&r_eph_pub).to_bytes();

        let mut keys = derive_hybrid_session(&dh_ee, &dh_es, &dh_se, &pq_ss, &h, true);
        let confirm = keys.decrypt_frame(confirm_ct)?;
        if confirm.as_slice() != CONFIRM_MAGIC {
            return Err(());
        }
        Ok(keys)
    }
}

/// Responder (nRF52840 Dongle) handles `MSG_NOISE_HANDSHAKE_1` against a single pinned peer.
pub fn respond_handshake(
    responder_static_bytes: [u8; 32],
    pinned_initiator_pub: &[u8; 32],
    msg1: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<(SessionKeys, Vec<u8>), u8> {
    respond_handshake_multi(responder_static_bytes, &[*pinned_initiator_pub], msg1, rng)
}

/// Responder (nRF52840 Dongle) handles `MSG_NOISE_HANDSHAKE_1` against up to `MAX_PAIRED_PEERS`
/// pinned initiator public keys (constant-time scan across all entries).
pub fn respond_handshake_multi(
    responder_static_bytes: [u8; 32],
    pinned_peers: &[[u8; 32]],
    msg1: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<(SessionKeys, Vec<u8>), u8> {
    let expected_len = 1 + 32 + 32 + MLKEM768_EK_LEN;
    if msg1.len() != expected_len || msg1[0] != MSG_NOISE_HANDSHAKE_1 {
        return Err(ERR_BAD_FRAME);
    }
    if pinned_peers.is_empty() {
        return Err(ERR_UNPAIRED);
    }
    let i_eph_bytes: [u8; 32] = msg1[1..33].try_into().map_err(|_| ERR_BAD_FRAME)?;
    let i_stat_bytes: [u8; 32] = msg1[33..65].try_into().map_err(|_| ERR_BAD_FRAME)?;
    let mut matched = subtle::Choice::from(0u8);
    for peer in pinned_peers {
        matched |= i_stat_bytes.ct_eq(peer);
    }
    if !bool::from(matched) {
        return Err(ERR_AUTH_FAILED);
    }
    let pq_ek_slice = &msg1[65..65 + MLKEM768_EK_LEN];
    let pq_ek_enc = ml_kem::Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(pq_ek_slice)
        .map_err(|_| ERR_BAD_FRAME)?;
    let pq_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&pq_ek_enc);

    let r_static = X25519Secret::from(responder_static_bytes);
    let r_stat_pub = X25519Pub::from(&r_static);

    let mut r_eph_bytes = [0u8; 32];
    rng.fill_bytes(&mut r_eph_bytes);
    let r_eph = X25519Secret::from(r_eph_bytes);
    let r_eph_pub = X25519Pub::from(&r_eph);

    let (pq_ct, pq_ss_enc) = pq_ek.encapsulate(rng).map_err(|_| ERR_AUTH_FAILED)?;
    let mut pq_ss = [0u8; 32];
    pq_ss.copy_from_slice(pq_ss_enc.as_slice());

    let i_eph_pub = X25519Pub::from(i_eph_bytes);
    let i_stat_pub = X25519Pub::from(i_stat_bytes);

    let h = compute_transcript(
        i_eph_pub.as_bytes(),
        r_eph_pub.as_bytes(),
        i_stat_pub.as_bytes(),
        r_stat_pub.as_bytes(),
        pq_ek_slice,
        pq_ct.as_slice(),
    );

    let dh_ee = r_eph.diffie_hellman(&i_eph_pub).to_bytes();
    let dh_es = r_static.diffie_hellman(&i_eph_pub).to_bytes();
    let dh_se = r_eph.diffie_hellman(&i_stat_pub).to_bytes();

    let mut keys = derive_hybrid_session(&dh_ee, &dh_es, &dh_se, &pq_ss, &h, false);
    let confirm_ct = keys
        .encrypt_frame(CONFIRM_MAGIC)
        .map_err(|_| ERR_AUTH_FAILED)?;

    let mut msg2 = Vec::with_capacity(1 + 32 + 32 + MLKEM768_CT_LEN + confirm_ct.len());
    msg2.push(MSG_NOISE_HANDSHAKE_2);
    msg2.extend_from_slice(r_eph_pub.as_bytes());
    msg2.extend_from_slice(r_stat_pub.as_bytes());
    msg2.extend_from_slice(pq_ct.as_slice());
    msg2.extend_from_slice(&confirm_ct);
    Ok((keys, msg2))
}

/// Derives X25519 public key bytes from a 32-byte static secret.
pub fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    let sk = X25519Secret::from(*secret);
    X25519Pub::from(&sk).to_bytes()
}

/// RPC envelope inside encrypted `MSG_NOISE_RPC`:
/// `[opcode: u8 | req_id: u16 LE | app_auth_nonce: 8 bytes | payload...]`
pub const RPC_HEADER_LEN: usize = 1 + 2 + 8;

pub fn encode_rpc_request(
    opcode: u8,
    req_id: u16,
    app_auth_nonce: &[u8; 8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RPC_HEADER_LEN + payload.len());
    out.push(opcode);
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(app_auth_nonce);
    out.extend_from_slice(payload);
    out
}

pub fn decode_rpc_request(buf: &[u8]) -> Result<(u8, u16, [u8; 8], &[u8]), ()> {
    if buf.len() < RPC_HEADER_LEN {
        return Err(());
    }
    let opcode = buf[0];
    let req_id = u16::from_le_bytes([buf[1], buf[2]]);
    let nonce: [u8; 8] = buf[3..11].try_into().map_err(|_| ())?;
    Ok((opcode, req_id, nonce, &buf[11..]))
}

/// RPC response envelope: `[opcode: u8 | req_id: u16 LE | status: u8 | payload...]`
pub fn encode_rpc_response(opcode: u8, req_id: u16, status: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(opcode);
    out.extend_from_slice(&req_id.to_le_bytes());
    out.push(status);
    out.extend_from_slice(payload);
    out
}

pub fn decode_rpc_response(buf: &[u8]) -> Result<(u8, u16, u8, &[u8]), ()> {
    if buf.len() < 4 {
        return Err(());
    }
    let opcode = buf[0];
    let req_id = u16::from_le_bytes([buf[1], buf[2]]);
    let status = buf[3];
    Ok((opcode, req_id, status, &buf[4..]))
}

/// Tier-2 AEAD backup envelope derived from 32-byte backup key.
pub fn seal_state_backup(
    backup_key: &[u8; 32],
    nonce12: [u8; 12],
    state_blob: &[u8],
) -> Result<Vec<u8>, ()> {
    let ct = aead_encrypt(backup_key, &nonce12, state_blob)?;
    let mut envelope = Vec::with_capacity(1 + 12 + ct.len());
    envelope.push(0x01);
    envelope.extend_from_slice(&nonce12);
    envelope.extend_from_slice(&ct);
    Ok(envelope)
}

pub fn open_state_backup(backup_key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>, ()> {
    if envelope.len() < 13 || envelope[0] != 0x01 {
        return Err(());
    }
    let nonce12: [u8; 12] = envelope[1..13].try_into().map_err(|_| ())?;
    aead_decrypt(backup_key, &nonce12, &envelope[13..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn chunking_and_noise_xxhfs_rpc_roundtrip() {
        let mut rng = OsRng;
        let i_sec = [0x11u8; 32];
        let r_sec = [0x22u8; 32];
        let i_pub = x25519_public_from_secret(&i_sec);
        let r_pub = x25519_public_from_secret(&r_sec);

        let (init, msg1) = InitiatorHandshake::start(i_sec, r_pub, &mut rng);

        // Simulate BLE 244-byte ATT MTU chunking for msg1
        let mut rx_r = ChunkReassembler::new();
        let mut reassembled1 = None;
        for c in chunk_message(&msg1, 244) {
            reassembled1 = rx_r.push_chunk(&c).unwrap();
        }
        let msg1_rx = reassembled1.unwrap();
        assert_eq!(msg1_rx, msg1);

        // Responder authenticates pinned peer & replies
        let (mut resp_keys, msg2) = respond_handshake(r_sec, &i_pub, &msg1_rx, &mut rng).unwrap();

        // Simulate BLE 20-byte minimum ATT MTU chunking for msg2
        let mut rx_i = ChunkReassembler::new();
        let mut reassembled2 = None;
        for c in chunk_message(&msg2, 20) {
            reassembled2 = rx_i.push_chunk(&c).unwrap();
        }
        let msg2_rx = reassembled2.unwrap();

        let mut init_keys = init.finish(&msg2_rx).unwrap();

        // Encrypted RPC roundtrip
        let req = encode_rpc_request(RPC_CTAP2_CBOR, 7, &[0xAA; 8], &[0x04]);
        let ct = init_keys.encrypt_frame(&req).unwrap();
        let pt = resp_keys.decrypt_frame(&ct).unwrap();
        let (op, id, nonce, payload) = decode_rpc_request(&pt).unwrap();
        assert_eq!((op, id, nonce, payload), (RPC_CTAP2_CBOR, 7, [0xAA; 8], &[0x04][..]));

        // Unpinned peer is rejected; multi-peer table accepts any of up to 4 pinned peers
        let wrong_pub = [0x99u8; 32];
        assert_eq!(
            respond_handshake(r_sec, &wrong_pub, &msg1_rx, &mut rng).err(),
            Some(ERR_AUTH_FAILED)
        );
        let peer_table = [[0x55u8; 32], i_pub, [0x66u8; 32], [0x77u8; 32]];
        assert!(respond_handshake_multi(r_sec, &peer_table, &msg1_rx, &mut rng).is_ok());
        let bad_table = [[0x55u8; 32], [0x66u8; 32]];
        assert_eq!(
            respond_handshake_multi(r_sec, &bad_table, &msg1_rx, &mut rng).err(),
            Some(ERR_AUTH_FAILED)
        );
    }

    #[test]
    fn chunk_reassembler_tolerates_duplicate_ble_notifications() {
        let payload = alloc::vec![0x42u8; 1179];
        let chunks = chunk_message(&payload, 244);
        assert_eq!(chunks.len(), 5);
        let mut rx = ChunkReassembler::new();
        let mut out = None;
        for c in &chunks {
            // Simulate BlueZ emitting each notification 3 times in a row.
            for _ in 0..3 {
                if let Ok(Some(msg)) = rx.push_chunk(c) {
                    out = Some(msg);
                    break;
                }
            }
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn spake2_ble_pairing_roundtrip_and_wrong_code_rejection() {
        let mut rng = OsRng;
        let salt = b"opensk-ble-spake2-salt";
        let (w0, w1, l_bytes) = spake2::spake2_derive_verifier(b"8472-9103", salt);

        let host_pub = x25519_public_from_secret(&[0x33u8; 32]);
        let dongle_pub = x25519_public_from_secret(&[0x44u8; 32]);
        let ble_addr = [0x2A, 0x1B, 0xB2, 0xFC, 0xCE, 0xF7];

        // Happy path
        let (init, msg1) = spake2::Spake2Initiator::start(w0, w1, &mut rng);
        let (resp, msg2) =
            spake2::Spake2Responder::handle_start(w0, l_bytes, &msg1, &mut rng).unwrap();
        let (pair_key, msg3) = init.handle_resp(&msg2, &host_pub).unwrap();
        let (rx_host_pub, msg4) = resp.handle_finish(&msg3, &dongle_pub, &ble_addr).unwrap();
        assert_eq!(rx_host_pub, host_pub);

        let (rx_dongle_pub, rx_addr) = pair_key.open_ok(&msg4).unwrap();
        assert_eq!(rx_dongle_pub, dongle_pub);
        assert_eq!(rx_addr, ble_addr);

        // Wrong pairing code must fail confirmation
        let (bad_w0, bad_w1, _) = spake2::spake2_derive_verifier(b"0000-0000", salt);
        let (bad_init, bad_msg1) = spake2::Spake2Initiator::start(bad_w0, bad_w1, &mut rng);
        let (_resp2, msg2_bad) =
            spake2::Spake2Responder::handle_start(w0, l_bytes, &bad_msg1, &mut rng).unwrap();
        assert!(bad_init.handle_resp(&msg2_bad, &host_pub).is_err());
    }

    #[test]
    fn bip39_recovery_and_mldsa44_passkey_roundtrip() {
        let bip39_seed64 = [0x5Au8; 64];
        let master_seed = pq::derive_master_seed_from_bip39(&bip39_seed64);

        // Cross-device Tier-2 AEAD backup works from the same BIP39 seed
        let k1 = pq::derive_tier2_backup_key(&master_seed);
        let env = seal_state_backup(&k1, [0x11; 12], b"passkeys+oath").unwrap();
        let k2 = pq::derive_tier2_backup_key(&pq::derive_master_seed_from_bip39(&bip39_seed64));
        assert_eq!(open_state_backup(&k2, &env).unwrap(), b"passkeys+oath");

        // ML-DSA-44 (-48) credential mint + sign + verify
        let rp_id_hash = sha256(b"webauthn.io");
        let client_data_hash = sha256(b"challenge-123");
        let nonce = [0x77u8; 16];
        let (cred_id, pk) = pq::mldsa44_make_credential(&master_seed, &rp_id_hash, nonce);
        assert_eq!(pk.len(), pq::MLDSA44_PK_LEN);

        let sig =
            pq::mldsa44_sign_assertion(&master_seed, &rp_id_hash, &cred_id, &client_data_hash)
                .unwrap();
        assert_eq!(sig.len(), pq::MLDSA44_SIG_LEN);
        assert!(pq::mldsa44_verify_assertion(
            &pk,
            &rp_id_hash,
            &client_data_hash,
            &sig
        ));

        // Tampered cred_id or wrong RP is rejected
        let mut bad_cred = cred_id;
        bad_cred[10] ^= 0xFF;
        assert!(
            pq::mldsa44_sign_assertion(&master_seed, &rp_id_hash, &bad_cred, &client_data_hash)
                .is_err()
        );
        let wrong_rp = sha256(b"evil.example");
        assert!(
            pq::mldsa44_sign_assertion(&master_seed, &wrong_rp, &cred_id, &client_data_hash)
                .is_err()
        );
    }
}
