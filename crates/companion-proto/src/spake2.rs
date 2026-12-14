//! RFC 9383 SPAKE2+ PAKE over Ristretto255 for buttonless BLE-only pairing fallback.
//!
//! Security properties:
//! - Dongle stores only `(w0, L = w1 * G)` (never `w1` or the plaintext pairing code).
//! - Single-use verifier is burned immediately on successful pairing; 5-attempt lockout on failure.
//! - Mutual key confirmation (`cA`, `cB`) via HMAC-SHA256 over the full transcript `TT`.
//! - Static X25519 keys are exchanged AEAD-encrypted under the PAKE-derived pairing key.

use alloc::vec::Vec;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    ERR_AUTH_FAILED, ERR_BAD_FRAME, MSG_SPAKE2_FINISH, MSG_SPAKE2_OK, MSG_SPAKE2_RESP,
    MSG_SPAKE2_START, aead_decrypt, aead_encrypt,
};

type HmacSha256 = Hmac<Sha256>;

const SPAKE2_CONTEXT: &[u8] = b"OpenSK-BLE/SPAKE2+-Ristretto255-SHA256/v1";
const SPAKE2_M_SEED: &[u8] = b"OpenSK-BLE/SPAKE2+/M-point/v1";
const SPAKE2_N_SEED: &[u8] = b"OpenSK-BLE/SPAKE2+/N-point/v1";
const SPAKE2_KDF_ROUNDS: u32 = 4096;

const NONCE_HOST_PUB: [u8; 12] = *b"OSK-SPK2-H2D";
const NONCE_DONGLE_PUB: [u8; 12] = *b"OSK-SPK2-D2H";

fn point_m() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(SPAKE2_M_SEED)
}

fn point_n() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(SPAKE2_N_SEED)
}

fn scalar_from_wide(label: &[u8], code: &[u8], salt: &[u8]) -> Scalar {
    // Stretched iterated HMAC-SHA256 -> 64-byte uniform expansion -> Scalar::from_bytes_mod_order_wide.
    let mut state = [0u8; 32];
    {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(code).expect("HMAC key");
        mac.update(SPAKE2_CONTEXT);
        mac.update(label);
        mac.update(salt);
        state.copy_from_slice(&mac.finalize().into_bytes());
    }
    for i in 0..SPAKE2_KDF_ROUNDS {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&state).expect("HMAC key");
        mac.update(code);
        mac.update(&i.to_le_bytes());
        state.copy_from_slice(&mac.finalize().into_bytes());
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), &state);
    let mut wide = [0u8; 64];
    hk.expand(label, &mut wide).expect("64B expand");
    state.zeroize();
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    s
}

/// Derives SPAKE2+ prover secrets `(w0, w1)` and responder verifier `L = w1 * G`.
///
/// The dongle stores only `(w0, L)` (`64` bytes). The pairing host derives `(w0, w1)` from
/// the one-time pairing code entered by the user.
pub fn spake2_derive_verifier(code: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let w0 = scalar_from_wide(b"opensk-ble/spake2/w0", code, salt);
    let w1 = scalar_from_wide(b"opensk-ble/spake2/w1", code, salt);
    let l_point = w1 * G;
    (w0.to_bytes(), w1.to_bytes(), l_point.compress().to_bytes())
}

fn random_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    s
}

fn decode_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, ()> {
    CompressedRistretto(*bytes).decompress().ok_or(())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Spake2Keys {
    k_confirm_a: [u8; 32],
    k_confirm_b: [u8; 32],
    k_aead: [u8; 32],
}

fn derive_spake2_keys(
    p_a: &[u8; 32],
    p_b: &[u8; 32],
    z: &RistrettoPoint,
    v: &RistrettoPoint,
    w0: &Scalar,
) -> (Spake2Keys, [u8; 32], [u8; 32]) {
    let z_bytes = z.compress().to_bytes();
    let v_bytes = v.compress().to_bytes();
    let w0_bytes = w0.to_bytes();

    // RFC 9383 transcript TT = len||context || len||pA || len||pB || len||Z || len||V || len||w0
    let mut h = Sha256::new();
    for part in [
        SPAKE2_CONTEXT,
        &p_a[..],
        &p_b[..],
        &z_bytes[..],
        &v_bytes[..],
        &w0_bytes[..],
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let tt: [u8; 32] = h.finalize().into();

    let hk = Hkdf::<Sha256>::new(Some(&tt), &tt);
    let mut k_confirm_a = [0u8; 32];
    let mut k_confirm_b = [0u8; 32];
    let mut k_aead = [0u8; 32];
    hk.expand(b"opensk-ble/spake2/confirm-a", &mut k_confirm_a)
        .expect("32B");
    hk.expand(b"opensk-ble/spake2/confirm-b", &mut k_confirm_b)
        .expect("32B");
    hk.expand(b"opensk-ble/spake2/pair-aead", &mut k_aead)
        .expect("32B");

    let mut mac_a = <HmacSha256 as Mac>::new_from_slice(&k_confirm_a).expect("HMAC");
    mac_a.update(p_b);
    let c_a: [u8; 32] = mac_a.finalize().into_bytes().into();

    let mut mac_b = <HmacSha256 as Mac>::new_from_slice(&k_confirm_b).expect("HMAC");
    mac_b.update(p_a);
    let c_b: [u8; 32] = mac_b.finalize().into_bytes().into();

    (
        Spake2Keys {
            k_confirm_a,
            k_confirm_b,
            k_aead,
        },
        c_a,
        c_b,
    )
}

/// Paired AEAD key held by the initiator until `MSG_SPAKE2_OK` is decrypted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2PairingKey {
    k_aead: [u8; 32],
}

impl Spake2PairingKey {
    /// Decrypts `MSG_SPAKE2_OK` (`[0x14 | aead_enc(dongle_x25519_pub(32) | ble_addr(6))]`).
    pub fn open_ok(self, msg4: &[u8]) -> Result<([u8; 32], [u8; 6]), ()> {
        if msg4.len() < 1 + 38 + 16 || msg4[0] != MSG_SPAKE2_OK {
            return Err(());
        }
        let plain = aead_decrypt(&self.k_aead, &NONCE_DONGLE_PUB, &msg4[1..])?;
        if plain.len() != 38 {
            return Err(());
        }
        let dongle_pub: [u8; 32] = plain[0..32].try_into().map_err(|_| ())?;
        let ble_addr: [u8; 6] = plain[32..38].try_into().map_err(|_| ())?;
        Ok((dongle_pub, ble_addr))
    }
}

/// Companion host (prover) SPAKE2+ initiator.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2Initiator {
    w0: [u8; 32],
    w1: [u8; 32],
    x: [u8; 32],
    p_a: [u8; 32],
}

impl Spake2Initiator {
    /// Starts SPAKE2+ pairing and returns `MSG_SPAKE2_START`: `[0x11 | pA(32)]`.
    pub fn start(w0_bytes: [u8; 32], w1_bytes: [u8; 32], rng: &mut impl CryptoRngCore) -> (Self, Vec<u8>) {
        let w0 = Scalar::from_bytes_mod_order(w0_bytes);
        let x = random_scalar(rng);
        let p_a = (w0 * point_m() + x * G).compress().to_bytes();

        let mut msg1 = Vec::with_capacity(33);
        msg1.push(MSG_SPAKE2_START);
        msg1.extend_from_slice(&p_a);

        (
            Self {
                w0: w0.to_bytes(),
                w1: Scalar::from_bytes_mod_order(w1_bytes).to_bytes(),
                x: x.to_bytes(),
                p_a,
            },
            msg1,
        )
    }

    /// Consumes `MSG_SPAKE2_RESP` (`[0x12 | pB(32) | cB(32)]`), verifies `cB`, and produces
    /// `MSG_SPAKE2_FINISH` (`[0x13 | cA(32) | aead_enc(host_x25519_pub(32))]`).
    pub fn handle_resp(
        self,
        msg2: &[u8],
        host_x25519_pub: &[u8; 32],
    ) -> Result<(Spake2PairingKey, Vec<u8>), ()> {
        if msg2.len() != 1 + 32 + 32 || msg2[0] != MSG_SPAKE2_RESP {
            return Err(());
        }
        let p_b_bytes: [u8; 32] = msg2[1..33].try_into().map_err(|_| ())?;
        let c_b_rx: [u8; 32] = msg2[33..65].try_into().map_err(|_| ())?;
        let p_b = decode_point(&p_b_bytes)?;

        let w0 = Scalar::from_bytes_mod_order(self.w0);
        let w1 = Scalar::from_bytes_mod_order(self.w1);
        let x = Scalar::from_bytes_mod_order(self.x);

        let unblinded = p_b - w0 * point_n();
        let z = x * unblinded;
        let v = w1 * unblinded;

        let (keys, c_a, c_b_expected) = derive_spake2_keys(&self.p_a, &p_b_bytes, &z, &v, &w0);
        if !bool::from(c_b_rx.ct_eq(&c_b_expected)) {
            return Err(());
        }

        let ct = aead_encrypt(&keys.k_aead, &NONCE_HOST_PUB, host_x25519_pub)?;
        let mut msg3 = Vec::with_capacity(1 + 32 + ct.len());
        msg3.push(MSG_SPAKE2_FINISH);
        msg3.extend_from_slice(&c_a);
        msg3.extend_from_slice(&ct);

        Ok((
            Spake2PairingKey {
                k_aead: keys.k_aead,
            },
            msg3,
        ))
    }
}

/// nRF52840 dongle (verifier) SPAKE2+ responder.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2Responder {
    expected_c_a: [u8; 32],
    k_aead: [u8; 32],
}

impl Spake2Responder {
    /// Consumes `MSG_SPAKE2_START` (`[0x11 | pA(32)]`) using stored verifier `(w0, L)`,
    /// and produces `MSG_SPAKE2_RESP` (`[0x12 | pB(32) | cB(32)]`).
    pub fn handle_start(
        w0_bytes: [u8; 32],
        l_bytes: [u8; 32],
        msg1: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, Vec<u8>), u8> {
        if msg1.len() != 33 || msg1[0] != MSG_SPAKE2_START {
            return Err(ERR_BAD_FRAME);
        }
        let p_a_bytes: [u8; 32] = msg1[1..33].try_into().map_err(|_| ERR_BAD_FRAME)?;
        let p_a = decode_point(&p_a_bytes).map_err(|_| ERR_BAD_FRAME)?;
        let l_point = decode_point(&l_bytes).map_err(|_| ERR_AUTH_FAILED)?;

        let w0 = Scalar::from_bytes_mod_order(w0_bytes);
        let y = random_scalar(rng);
        let p_b = (w0 * point_n() + y * G).compress().to_bytes();

        let z = y * (p_a - w0 * point_m());
        let v = y * l_point;

        let (keys, c_a, c_b) = derive_spake2_keys(&p_a_bytes, &p_b, &z, &v, &w0);

        let mut msg2 = Vec::with_capacity(1 + 32 + 32);
        msg2.push(MSG_SPAKE2_RESP);
        msg2.extend_from_slice(&p_b);
        msg2.extend_from_slice(&c_b);

        Ok((
            Self {
                expected_c_a: c_a,
                k_aead: keys.k_aead,
            },
            msg2,
        ))
    }

    /// Consumes `MSG_SPAKE2_FINISH` (`[0x13 | cA(32) | aead_enc(host_x25519_pub(32))]`),
    /// verifies `cA`, decrypts `host_x25519_pub`, and returns `(host_pub, MSG_SPAKE2_OK)`.
    pub fn handle_finish(
        self,
        msg3: &[u8],
        dongle_x25519_pub: &[u8; 32],
        ble_addr: &[u8; 6],
    ) -> Result<([u8; 32], Vec<u8>), u8> {
        if msg3.len() != 1 + 32 + 32 + 16 || msg3[0] != MSG_SPAKE2_FINISH {
            return Err(ERR_BAD_FRAME);
        }
        let c_a_rx: [u8; 32] = msg3[1..33].try_into().map_err(|_| ERR_BAD_FRAME)?;
        if !bool::from(c_a_rx.ct_eq(&self.expected_c_a)) {
            return Err(ERR_AUTH_FAILED);
        }
        let plain = aead_decrypt(&self.k_aead, &NONCE_HOST_PUB, &msg3[33..])
            .map_err(|_| ERR_AUTH_FAILED)?;
        let host_pub: [u8; 32] = plain.try_into().map_err(|_| ERR_BAD_FRAME)?;

        let mut resp_plain = [0u8; 38];
        resp_plain[0..32].copy_from_slice(dongle_x25519_pub);
        resp_plain[32..38].copy_from_slice(ble_addr);
        let ct = aead_encrypt(&self.k_aead, &NONCE_DONGLE_PUB, &resp_plain)
            .map_err(|_| ERR_AUTH_FAILED)?;

        let mut msg4 = Vec::with_capacity(1 + ct.len());
        msg4.push(MSG_SPAKE2_OK);
        msg4.extend_from_slice(&ct);
        Ok((host_pub, msg4))
    }
}
