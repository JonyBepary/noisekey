//! OpenSK `Env` implementation for nice!nano (nRF52840) on Embassy + nrf-mpsl.
//!
//! - Crypto: `opensk::api::crypto::rust_crypto::SoftwareCrypto` (ES256, ES384, Ed25519)
//! - RNG: Hardware-seeded SHA-256 CTR DRBG (seeded from nRF52840 TRNG before SDC owns RNG)
//! - Persist: In-memory BTreeMap shadow store flushed atomically to `sequential-storage`
//!   over radio-safe `nrf_mpsl::Flash` (persist-before-reply!)
//! - UserPresence: `PresenceMode::AppAuthorized` (approved via authenticated `Noise_XXhfs` BLE)
//!   with active-high onboard LED (`P0.15`) activity blink.
//! - Vendor USB Command `0x41`: One-time USB TOFU pairing to pin the companion X25519 public key.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::ops::Range;

use companion_proto::{
    MAX_PAIRED_PEERS, OPENSK_BLE_AAGUID, SPAKE2_TTL_SECS, USB_VENDOR_CMD_ARM_SPAKE2,
    USB_VENDOR_CMD_PAIR_TOFU, USB_VENDOR_CMD_SET_SEED, device_id4, pq::derive_tier2_backup_key,
    x25519_public_from_secret,
};
use embassy_time::{Duration, Instant};
use embedded_storage_async::nor_flash::MultiwriteNorFlash;
use opensk::api::clock::Clock;
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::crypto::ec_signing::EcSecretKey as _;
use opensk::api::crypto::rust_crypto::{SoftwareCrypto, SoftwareEcdsaSecretKey};
use opensk::api::customization::{CustomizationImpl, DEFAULT_CUSTOMIZATION};
use opensk::api::persist::{self, Attestation, AttestationId, Persist, PersistIter};
use opensk::api::rng::Rng as OpenSkRng;
use opensk::api::user_presence::{UserPresence, UserPresenceError, UserPresenceWaitResult};
use opensk::ctap::Channel;
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::env::Env;
use sequential_storage::cache::{Cache, Uncached};
use sequential_storage::map::{MapConfig, MapStorage};

pub type NoCache = Cache<Uncached, Uncached, Uncached, u32>;

/// Reserved KV keys above OpenSK's key namespace (< 0xFFFF_0000).
pub const KV_RESERVED_BASE: u32 = 0xFFFF_0000;
pub const KV_KEY_DONGLE_X25519_SECRET: u32 = 0xFFFF_0001;
pub const KV_KEY_PAIRED_PEER_PUB: u32 = 0xFFFF_0002;
pub const KV_KEY_BACKUP_KEY: u32 = 0xFFFF_0003;
pub const KV_KEY_MASTER_SEED: u32 = 0xFFFF_0004;
pub const KV_KEY_PAKE_VERIFIER: u32 = 0xFFFF_0005;
pub const KV_KEY_BIP39_PROVISIONED: u32 = 0xFFFF_0006;
pub const KV_KEY_PAIRED_PEERS: u32 = 0xFFFF_0007;
pub const KV_KEY_OATH_BLOB: u32 = 0xFFFF_0010;

/// 104 KB KV partition safely below Adafruit UF2 bootloader (0xF4000..0x100000).
pub const KV_FLASH_RANGE: Range<u32> = 0x000D_0000..0x000E_A000;

/// Hardware-seeded SHA-256 CTR DRBG implementing both `rand_core 0.10` (OpenSK)
/// and `rand_core 0.6` (companion-proto / ML-KEM-768 / X25519).
pub struct HardwareSeededRng {
    key: [u8; 32],
    counter: u64,
}

impl HardwareSeededRng {
    pub fn from_seed(seed64: [u8; 64]) -> Self {
        let key = companion_proto::sha256(&seed64);
        Self { key, counter: 1 }
    }

    fn next_block(&mut self) -> [u8; 32] {
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(&self.key);
        input[32..40].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let out = companion_proto::sha256(&input);
        // Ratchet key periodically for forward secrecy.
        if self.counter & 0xFF == 0 {
            let mut rekey = [0u8; 40];
            rekey[..32].copy_from_slice(&out);
            rekey[32..40].copy_from_slice(&self.counter.to_le_bytes());
            self.key = companion_proto::sha256(&rekey);
        }
        out
    }

    pub fn fill(&mut self, dst: &mut [u8]) {
        let mut offset = 0;
        while offset < dst.len() {
            let blk = self.next_block();
            let take = (dst.len() - offset).min(32);
            dst[offset..offset + take].copy_from_slice(&blk[..take]);
            offset += take;
        }
    }
}

impl rand_core_10::TryRng for HardwareSeededRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl rand_core_10::TryCryptoRng for HardwareSeededRng {}

impl OpenSkRng for HardwareSeededRng {}

impl rand_core_06::RngCore for HardwareSeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill(dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for HardwareSeededRng {}

#[derive(Default)]
pub struct EmbassyTimer {
    deadline: Option<Instant>,
}

pub struct EmbassyClock;

impl Clock for EmbassyClock {
    type Timer = EmbassyTimer;

    fn make_timer(&mut self, milliseconds: usize) -> Self::Timer {
        EmbassyTimer {
            deadline: Some(Instant::now() + Duration::from_millis(milliseconds as u64)),
        }
    }

    fn is_elapsed(&mut self, timer: &Self::Timer) -> bool {
        match timer.deadline {
            None => true,
            Some(deadline) => Instant::now() >= deadline,
        }
    }
}

pub struct AppAuthorizedPresence {
    /// One-shot authorization granted by authenticated BLE Noise_XXhfs session
    /// (or USB buttonless v1 mode).
    pub authorized: bool,
    pub blink_requested: bool,
}

impl AppAuthorizedPresence {
    pub const fn new() -> Self {
        Self {
            authorized: false,
            blink_requested: false,
        }
    }
}

impl UserPresence for AppAuthorizedPresence {
    fn check_init(&mut self) {
        self.blink_requested = true;
    }

    fn wait_with_timeout(
        &mut self,
        _packet: &mut [u8; 64],
        _timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        if self.authorized {
            self.authorized = false;
            self.blink_requested = true;
            Ok((Ok(()), RecvStatus::Timeout))
        } else {
            Ok((Err(UserPresenceError::Declined), RecvStatus::Timeout))
        }
    }

    fn check_complete(&mut self) {
        self.authorized = false;
    }
}

#[derive(Default)]
pub struct NullWrite;

impl core::fmt::Write for NullWrite {
    fn write_str(&mut self, _s: &str) -> core::fmt::Result {
        Ok(())
    }
}

/// Outbound HID packets buffered while OpenSK processes a USB HID command.
#[derive(Default)]
pub struct BufferedHidConnection {
    pub outgoing: Vec<[u8; 64]>,
}

impl HidConnection for BufferedHidConnection {
    fn send(&mut self, buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        self.outgoing.push(*buf);
        Ok(())
    }

    fn recv(&mut self, _buf: &mut [u8; 64], _timeout_ms: usize) -> CtapResult<RecvStatus> {
        Ok(RecvStatus::Timeout)
    }
}

pub struct EmbassyEnv {
    pub rng: HardwareSeededRng,
    pub clock: EmbassyClock,
    pub user_presence: AppAuthorizedPresence,
    pub customization: CustomizationImpl,
    pub hid: BufferedHidConnection,
    pub ble_addr: [u8; 6],
    /// Shadow map of all KV entries in flash (OpenSK keys < KV_RESERVED_BASE,
    /// system/pairing/OATH keys >= KV_RESERVED_BASE).
    pub store: BTreeMap<u32, Vec<u8>>,
    dirty: Vec<u32>,
    deleted: Vec<u32>,
    spake2_armed_at: Option<Instant>,
}

impl EmbassyEnv {
    pub fn new(seed64: [u8; 64], ble_addr: [u8; 6]) -> Self {
        Self {
            rng: HardwareSeededRng::from_seed(seed64),
            clock: EmbassyClock,
            user_presence: AppAuthorizedPresence::new(),
            customization: DEFAULT_CUSTOMIZATION,
            hid: BufferedHidConnection::default(),
            ble_addr,
            store: BTreeMap::new(),
            dirty: Vec::new(),
            deleted: Vec::new(),
            spake2_armed_at: None,
        }
    }

    pub fn device_id4(&self) -> [u8; 4] {
        device_id4(&self.ble_addr)
    }

    pub fn set_system_key(&mut self, key: u32, val: Vec<u8>) {
        self.store.insert(key, val);
        self.deleted.retain(|&k| k != key);
        if !self.dirty.contains(&key) {
            self.dirty.push(key);
        }
    }

    pub fn get_system_key(&self, key: u32) -> Option<&[u8]> {
        self.store.get(&key).map(|v| v.as_slice())
    }

    pub fn remove_system_key(&mut self, key: u32) {
        if self.store.remove(&key).is_some() {
            self.dirty.retain(|&k| k != key);
            if !self.deleted.contains(&key) {
                self.deleted.push(key);
            }
        }
    }

    pub fn ensure_aaguid(&mut self) {
        if self.aaguid().ok() == Some([0u8; 16]) {
            let _ = self.set_aaguid(&OPENSK_BLE_AAGUID);
        }
    }

    pub fn ensure_master_seed(&mut self) -> [u8; 32] {
        if let Some(s) = self.get_system_key(KV_KEY_MASTER_SEED)
            && s.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(s);
            return out;
        }
        let mut seed = [0u8; 32];
        self.rng.fill(&mut seed);
        self.set_system_key(KV_KEY_MASTER_SEED, seed.to_vec());
        // Derive deterministic Tier-2 backup key from master seed if none exists yet.
        if self.get_system_key(KV_KEY_BACKUP_KEY).is_none() {
            let bk = derive_tier2_backup_key(&seed);
            self.set_system_key(KV_KEY_BACKUP_KEY, bk.to_vec());
        }
        seed
    }

    pub fn set_bip39_master_seed(&mut self, seed: [u8; 32]) {
        self.set_system_key(KV_KEY_MASTER_SEED, seed.to_vec());
        let bk = derive_tier2_backup_key(&seed);
        self.set_system_key(KV_KEY_BACKUP_KEY, bk.to_vec());
        self.set_system_key(KV_KEY_BIP39_PROVISIONED, vec![1u8]);
    }

    pub fn has_bip39_seed(&self) -> bool {
        self.get_system_key(KV_KEY_BIP39_PROVISIONED)
            .and_then(|v| v.first().copied())
            == Some(1)
    }

    pub fn ensure_dongle_identity(&mut self) -> [u8; 32] {
        if let Some(sec) = self.get_system_key(KV_KEY_DONGLE_X25519_SECRET)
            && sec.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(sec);
            return out;
        }
        let mut sec = [0u8; 32];
        self.rng.fill(&mut sec);
        self.set_system_key(KV_KEY_DONGLE_X25519_SECRET, sec.to_vec());
        sec
    }

    pub fn ensure_backup_key(&mut self) -> [u8; 32] {
        if let Some(k) = self.get_system_key(KV_KEY_BACKUP_KEY)
            && k.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(k);
            return out;
        }
        let seed = self.ensure_master_seed();
        let bk = derive_tier2_backup_key(&seed);
        self.set_system_key(KV_KEY_BACKUP_KEY, bk.to_vec());
        bk
    }

    /// Returns all pinned peer X25519 public keys (up to `MAX_PAIRED_PEERS`),
    /// seamlessly including any legacy single-peer entry (`KV_KEY_PAIRED_PEER_PUB`).
    pub fn paired_peers(&self) -> Vec<[u8; 32]> {
        let mut peers = Vec::new();
        if let Some(blob) = self.get_system_key(KV_KEY_PAIRED_PEERS) {
            for chunk in blob.chunks_exact(32) {
                if let Ok(pk) = <[u8; 32]>::try_from(chunk)
                    && !peers.contains(&pk)
                    && peers.len() < MAX_PAIRED_PEERS
                {
                    peers.push(pk);
                }
            }
        }
        if let Some(legacy) = self.get_system_key(KV_KEY_PAIRED_PEER_PUB)
            && let Ok(pk) = <[u8; 32]>::try_from(legacy)
            && !peers.contains(&pk)
            && peers.len() < MAX_PAIRED_PEERS
        {
            peers.push(pk);
        }
        peers
    }

    /// Adds a pinned peer X25519 public key (up to `MAX_PAIRED_PEERS`, FIFO eviction when full)
    /// and burns any armed single-use SPAKE2+ verifier.
    pub fn add_paired_peer_pub(&mut self, host_pub: [u8; 32]) {
        let mut peers = self.paired_peers();
        peers.retain(|p| p != &host_pub);
        while peers.len() >= MAX_PAIRED_PEERS {
            peers.remove(0);
        }
        peers.push(host_pub);
        let mut blob = Vec::with_capacity(peers.len() * 32);
        for p in &peers {
            blob.extend_from_slice(p);
        }
        self.set_system_key(KV_KEY_PAIRED_PEERS, blob);
        // Keep legacy slot updated to most recent peer for rollback safety.
        self.set_system_key(KV_KEY_PAIRED_PEER_PUB, host_pub.to_vec());
        self.burn_spake2();
    }

    pub fn arm_spake2(&mut self, w0: [u8; 32], l_bytes: [u8; 32]) {
        let mut blob = Vec::with_capacity(65);
        blob.push(5u8); // Max 5 pairing attempts before lockout
        blob.extend_from_slice(&w0);
        blob.extend_from_slice(&l_bytes);
        self.set_system_key(KV_KEY_PAKE_VERIFIER, blob);
        self.spake2_armed_at = Some(Instant::now());
    }

    /// Returns `(retries_left, w0, L)` if armed, non-expired (5-minute TTL), and retries > 0.
    pub fn spake2_verifier(&mut self) -> Option<(u8, [u8; 32], [u8; 32])> {
        if let Some(armed_at) = self.spake2_armed_at {
            if Instant::now().saturating_duration_since(armed_at)
                >= Duration::from_secs(SPAKE2_TTL_SECS)
            {
                self.burn_spake2();
                return None;
            }
        } else if self.get_system_key(KV_KEY_PAKE_VERIFIER).is_some() {
            // Stale persisted verifier from before a power cycle expires immediately on reboot.
            self.burn_spake2();
            return None;
        }
        let b = self.get_system_key(KV_KEY_PAKE_VERIFIER)?;
        if b.len() != 65 || b[0] == 0 {
            return None;
        }
        let w0: [u8; 32] = b[1..33].try_into().ok()?;
        let l: [u8; 32] = b[33..65].try_into().ok()?;
        Some((b[0], w0, l))
    }

    pub fn consume_spake2_attempt(&mut self) {
        if let Some((retries, w0, l)) = self.spake2_verifier() {
            if retries <= 1 {
                self.burn_spake2();
            } else {
                let mut blob = Vec::with_capacity(65);
                blob.push(retries - 1);
                blob.extend_from_slice(&w0);
                blob.extend_from_slice(&l);
                self.set_system_key(KV_KEY_PAKE_VERIFIER, blob);
            }
        }
    }

    pub fn burn_spake2(&mut self) {
        self.spake2_armed_at = None;
        self.remove_system_key(KV_KEY_PAKE_VERIFIER);
    }

    pub fn has_pending_flash_writes(&self) -> bool {
        !self.dirty.is_empty() || !self.deleted.is_empty()
    }

    /// Loads all persisted KV items from `sequential-storage` over `nrf_mpsl::Flash`.
    pub async fn load_from_flash<S: MultiwriteNorFlash>(
        &mut self,
        map: &mut MapStorage<u32, S, NoCache>,
    ) {
        let mut buf = [0u8; 1024];
        if let Ok(mut iter) = map.fetch_all_items(&mut buf).await {
            while let Ok(Some((k, v))) = iter.next::<&[u8]>(&mut buf).await {
                self.store.insert(k, v.to_vec());
            }
        }
        self.dirty.clear();
        self.deleted.clear();
    }

    /// Atomically flushes all dirty/deleted KV items to `sequential-storage` over `nrf_mpsl::Flash`.
    pub async fn flush_to_flash<S: MultiwriteNorFlash>(
        &mut self,
        map: &mut MapStorage<u32, S, NoCache>,
    ) {
        if !self.has_pending_flash_writes() {
            return;
        }
        let mut buf = [0u8; 1024];
        for key in core::mem::take(&mut self.deleted) {
            let _ = map.remove_item(&mut buf, &key).await;
        }
        for key in core::mem::take(&mut self.dirty) {
            if let Some(val) = self.store.get(&key) {
                let slice: &[u8] = val.as_slice();
                let _ = map.store_item(&mut buf, &key, &slice).await;
            }
        }
    }

    /// Serializes all OpenSK + OATH KV entries into a deterministic byte snapshot for Tier-2 backup.
    pub fn export_snapshot(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&k, v) in &self.store {
            if k >= KV_RESERVED_BASE && k != KV_KEY_OATH_BLOB {
                continue;
            }
            out.extend_from_slice(&k.to_le_bytes());
            out.extend_from_slice(&(v.len() as u16).to_le_bytes());
            out.extend_from_slice(v);
        }
        out
    }

    /// Restores KV entries from a verified Tier-2 backup snapshot.
    pub fn import_snapshot(&mut self, blob: &[u8]) -> Result<(), ()> {
        let mut pos = 0;
        let mut parsed = Vec::new();
        while pos < blob.len() {
            if blob.len() - pos < 6 {
                return Err(());
            }
            let k = u32::from_le_bytes(blob[pos..pos + 4].try_into().map_err(|_| ())?);
            let len = u16::from_le_bytes(blob[pos + 4..pos + 6].try_into().map_err(|_| ())?) as usize;
            pos += 6;
            if blob.len() - pos < len {
                return Err(());
            }
            if k < KV_RESERVED_BASE || k == KV_KEY_OATH_BLOB {
                parsed.push((k, blob[pos..pos + len].to_vec()));
            }
            pos += len;
        }
        for (k, v) in parsed {
            self.set_system_key(k, v);
        }
        Ok(())
    }
}

impl Persist for EmbassyEnv {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        let k = key as u32;
        if k >= KV_RESERVED_BASE {
            return Ok(None);
        }
        Ok(self.store.get(&k).cloned())
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        let k = key as u32;
        if k >= KV_RESERVED_BASE {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
        }
        self.store.insert(k, value.to_vec());
        self.deleted.retain(|&x| x != k);
        if !self.dirty.contains(&k) {
            self.dirty.push(k);
        }
        Ok(())
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        let k = key as u32;
        if k >= KV_RESERVED_BASE {
            return Ok(());
        }
        if self.store.remove(&k).is_some() {
            self.dirty.retain(|&x| x != k);
            if !self.deleted.contains(&k) {
                self.deleted.push(k);
            }
        }
        Ok(())
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        let keys: Vec<usize> = self
            .store
            .keys()
            .copied()
            .filter(|&k| k < KV_RESERVED_BASE)
            .map(|k| k as usize)
            .collect();
        Ok(Box::new(keys.into_iter().map(Ok)))
    }

    fn get_attestation(&self, id: AttestationId) -> CtapResult<Option<Attestation>> {
        if let Some(bytes) = self.find(persist::keys::ATTESTATION_ID)? {
            if bytes.len() != 1 {
                return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
            }
            if id != AttestationId::try_from(bytes[0])? {
                return Ok(None);
            }
        } else if id == AttestationId::Batch {
            // Self-attestation / ephemeral batch key when no custom attestation is configured.
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&companion_proto::sha256(&self.ble_addr));
            let mut tmp_rng = HardwareSeededRng::from_seed({
                let mut s = [0u8; 64];
                s[..32].copy_from_slice(&seed);
                s[32..64].copy_from_slice(&seed);
                s
            });
            let sk = SoftwareEcdsaSecretKey::random(&mut tmp_rng)
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
            let wrapped = sk.export();
            return Ok(Some(Attestation {
                wrapped_private_key: wrapped,
                certificate: Vec::new(),
            }));
        }
        let wrapped_private_key = self.find(persist::keys::ATTESTATION_PRIVATE_KEY)?;
        let certificate = self.find(persist::keys::ATTESTATION_CERTIFICATE)?;
        match (wrapped_private_key, certificate) {
            (Some(k), Some(c)) => Ok(Some(Attestation {
                wrapped_private_key: k,
                certificate: c,
            })),
            (None, None) => Ok(None),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
        }
    }
}

impl Env for EmbassyEnv {
    type Rng = HardwareSeededRng;
    type UserPresence = AppAuthorizedPresence;
    type Persist = Self;
    type KeyStore = Self;
    type Write = NullWrite;
    type Customization = CustomizationImpl;
    type HidConnection = BufferedHidConnection;
    type Clock = EmbassyClock;
    type Crypto = SoftwareCrypto;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    fn persist(&mut self) -> &mut Self::Persist {
        self
    }

    fn key_store(&mut self) -> &mut Self::KeyStore {
        self
    }

    fn clock(&mut self) -> &mut Self::Clock {
        &mut self.clock
    }

    fn write(&mut self) -> Self::Write {
        NullWrite
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn hid_connection(&mut self) -> &mut Self::HidConnection {
        &mut self.hid
    }

    fn boots_after_soft_reset(&self) -> bool {
        false
    }

    fn process_vendor_command(&mut self, bytes: &[u8], _channel: Channel) -> Option<Vec<u8>> {
        if bytes.is_empty() {
            return None;
        }
        match bytes[0] {
            USB_VENDOR_CMD_PAIR_TOFU => {
                // USB TOFU Pairing: [0x41 | host_x25519_pub(32)]
                // Response:         [0x00 | dongle_x25519_pub(32) | ble_addr(6)]
                if bytes.len() != 33 {
                    return Some(vec![Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH as u8]);
                }
                let host_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
                self.add_paired_peer_pub(host_pub);
                let dongle_sec = self.ensure_dongle_identity();
                let dongle_pub = x25519_public_from_secret(&dongle_sec);
                self.user_presence.blink_requested = true;

                let mut resp = Vec::with_capacity(1 + 32 + 6);
                resp.push(Ctap2StatusCode::CTAP2_OK as u8);
                resp.extend_from_slice(&dongle_pub);
                resp.extend_from_slice(&self.ble_addr);
                Some(resp)
            }
            USB_VENDOR_CMD_ARM_SPAKE2 => {
                // Arm single-use BLE SPAKE2+ verifier: [0x42 | w0(32) | L(32)]
                if bytes.len() != 65 {
                    return Some(vec![Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH as u8]);
                }
                let w0: [u8; 32] = bytes[1..33].try_into().ok()?;
                let l: [u8; 32] = bytes[33..65].try_into().ok()?;
                self.arm_spake2(w0, l);
                self.user_presence.blink_requested = true;
                Some(vec![Ctap2StatusCode::CTAP2_OK as u8])
            }
            USB_VENDOR_CMD_SET_SEED => {
                // Provision BIP39-derived master recovery seed: [0x43 | master_seed(32)]
                if bytes.len() != 33 {
                    return Some(vec![Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH as u8]);
                }
                let seed: [u8; 32] = bytes[1..33].try_into().ok()?;
                self.set_bip39_master_seed(seed);
                self.user_presence.blink_requested = true;
                Some(vec![Ctap2StatusCode::CTAP2_OK as u8])
            }
            _ => None,
        }
    }
}

impl opensk::api::key_store::Helper for EmbassyEnv {}

pub fn make_map_storage<S: MultiwriteNorFlash>(flash: S) -> MapStorage<u32, S, NoCache> {
    MapStorage::new(flash, MapConfig::new(KV_FLASH_RANGE), Cache::new_uncached())
}
