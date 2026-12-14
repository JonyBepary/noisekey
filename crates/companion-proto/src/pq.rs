//! Post-Quantum Passkeys (RFC 9964 / FIPS 204 ML-DSA-44, COSE algorithm `-48`)
//! and deterministic BIP39 master-seed key derivation.

use alloc::vec::Vec;
use core_fsm::cred_id::{
    CRED_ID_LEN, CredAlg, CredIdParts, decode_and_verify_cred_id, encode_cred_id,
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// RFC 9964 COSE algorithm identifier for ML-DSA-44.
pub const COSE_ALG_ML_DSA_44: i32 = -48;
/// FIPS 204 ML-DSA-44 encoded public key size in bytes.
pub const MLDSA44_PK_LEN: usize = 1312;
/// FIPS 204 ML-DSA-44 encoded signature size in bytes.
pub const MLDSA44_SIG_LEN: usize = 2420;

/// PQ RPC sub-opcodes carried inside `RPC_PQ_OP` (`0x0C`).
pub const PQ_OP_MAKE_CREDENTIAL: u8 = 0x01;
pub const PQ_OP_GET_ASSERTION: u8 = 0x02;
pub const PQ_OP_GET_ALGS: u8 = 0x03;

/// Derives the 32-byte OpenSK-BLE master recovery seed from a standard 64-byte BIP39 seed.
pub fn derive_master_seed_from_bip39(bip39_seed64: &[u8; 64]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"opensk-ble/bip39-root/v1"), bip39_seed64);
    let mut out = [0u8; 32];
    hk.expand(b"opensk-ble/master-recovery-seed/v1", &mut out)
        .expect("32B expand");
    out
}

/// Derives the 32-byte Tier-2 AEAD backup encryption key from the master recovery seed.
pub fn derive_tier2_backup_key(master_seed: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master_seed);
    let mut out = [0u8; 32];
    hk.expand(b"opensk-ble/tier2-backup-key/v1", &mut out)
        .expect("32B expand");
    out
}

/// Derives the 32-byte credential ID MAC key from the master recovery seed.
pub fn derive_cred_mac_key(master_seed: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master_seed);
    let mut out = [0u8; 32];
    hk.expand(b"opensk-ble/cred-mac-key/v1", &mut out)
        .expect("32B expand");
    out
}

/// Derives a deterministic 32-byte FIPS 204 ML-DSA-44 keygen seed for `(rp_id_hash, nonce)`.
pub fn derive_mldsa44_seed(
    master_seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    nonce: &[u8; 16],
) -> [u8; 32] {
    let mut info = [0u8; 64];
    info[0..16].copy_from_slice(b"opensk-ble/mld44");
    info[16..48].copy_from_slice(rp_id_hash);
    info[48..64].copy_from_slice(nonce);
    let hk = Hkdf::<Sha256>::new(None, master_seed);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("32B expand");
    out
}

fn compute_cred_mac(master_seed: &[u8; 32], header32: &[u8], rp_id_hash: &[u8; 32]) -> [u8; 16] {
    let key = derive_cred_mac_key(master_seed);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC key");
    mac.update(header32);
    mac.update(rp_id_hash);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag[..16]);
    out
}

/// Mints a MAC-authenticated 48-byte ML-DSA-44 credential ID using verified `core-fsm::cred_id`.
pub fn mint_pq_cred_id(
    master_seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    nonce: [u8; 16],
    flags: u16,
) -> [u8; CRED_ID_LEN] {
    let mut rp_id_prefix = [0u8; 12];
    rp_id_prefix.copy_from_slice(&rp_id_hash[..12]);
    let draft = CredIdParts {
        alg: CredAlg::MlDsa44,
        nonce,
        flags,
        rp_id_prefix,
        mac: [0u8; 16],
    };
    let encoded_draft = encode_cred_id(&draft);
    let mac = compute_cred_mac(master_seed, &encoded_draft[..32], rp_id_hash);
    encode_cred_id(&CredIdParts { mac, ..draft })
}

/// Verifies a 48-byte ML-DSA-44 credential ID against `master_seed` and `rp_id_hash`.
pub fn verify_pq_cred_id(
    master_seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    cred_id: &[u8; CRED_ID_LEN],
) -> Result<CredIdParts, ()> {
    let mut rp_prefix = [0u8; 12];
    rp_prefix.copy_from_slice(&rp_id_hash[..12]);
    let expected_mac = compute_cred_mac(master_seed, &cred_id[..32], rp_id_hash);
    let parts = decode_and_verify_cred_id(cred_id, &rp_prefix, &expected_mac).map_err(|_| ())?;
    if parts.alg != CredAlg::MlDsa44 {
        return Err(());
    }
    Ok(parts)
}

#[inline(never)]
fn keygen_pk_bytes(seed_bytes: &[u8; 32]) -> Vec<u8> {
    let (pk, _sk) = ml_dsa_44::KG::keygen_from_seed(seed_bytes);
    pk.into_bytes().to_vec()
}

/// Creates a deterministic ML-DSA-44 credential and returns `(cred_id(48), verifying_key(1312))`.
#[inline(never)]
pub fn mldsa44_make_credential(
    master_seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    nonce: [u8; 16],
) -> ([u8; CRED_ID_LEN], Vec<u8>) {
    let cred_id = mint_pq_cred_id(master_seed, rp_id_hash, nonce, 0);
    let seed_bytes = derive_mldsa44_seed(master_seed, rp_id_hash, &nonce);
    let pk = keygen_pk_bytes(&seed_bytes);
    (cred_id, pk)
}

#[inline(never)]
fn sign_with_sk(sk: &ml_dsa_44::PrivateKey, msg: &[u8; 64]) -> Result<Vec<u8>, ()> {
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, b"opensk-ble/mldsa44-assertion")
        .map_err(|_| ())?;
    Ok(sig.to_vec())
}

/// Verifies `cred_id` and signs `rp_id_hash || client_data_hash` deterministically with ML-DSA-44.
#[inline(never)]
pub fn mldsa44_sign_assertion(
    master_seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    cred_id: &[u8; CRED_ID_LEN],
    client_data_hash: &[u8; 32],
) -> Result<Vec<u8>, ()> {
    let parts = verify_pq_cred_id(master_seed, rp_id_hash, cred_id)?;
    let seed_bytes = derive_mldsa44_seed(master_seed, rp_id_hash, &parts.nonce);
    let (_pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed_bytes);
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(rp_id_hash);
    msg[32..64].copy_from_slice(client_data_hash);
    sign_with_sk(&sk, &msg)
}

/// Verifies an ML-DSA-44 assertion signature on the host / relying party side.
pub fn mldsa44_verify_assertion(
    pk_bytes: &[u8],
    rp_id_hash: &[u8; 32],
    client_data_hash: &[u8; 32],
    sig_bytes: &[u8],
) -> bool {
    let Ok(pk_arr): Result<[u8; MLDSA44_PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; MLDSA44_SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(rp_id_hash);
    msg[32..64].copy_from_slice(client_data_hash);
    pk.verify(&msg, &sig_arr, b"opensk-ble/mldsa44-assertion")
}
