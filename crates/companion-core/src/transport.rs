//! BLE GATT `Noise_XXhfs` / `SPAKE2+` client and `HubEngine` with idle-release & auto-reconnect.
//!
//! - Discovers the dongle using CoreBluetooth-safe 4-byte `did` manufacturer data
//!   (`0xFFFF` + `"OK"` + `did[0..4]`) in addition to Service UUID, device name, and BLE address.
//! - Releases the single nRF52840 BLE connection after `idle_release` (default 20 s) so a phone
//!   or second paired host can connect cleanly without starving on the 1-BLE-slot firmware.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use btleplug::api::{Central, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Manager, Peripheral};
use companion_proto::{
    BLE_DEVICE_NAME, BLE_MFG_COMPANY_ID, BLE_MFG_MAGIC, ChunkReassembler, GATT_RX_CHAR_UUID_STR,
    GATT_SERVICE_UUID_STR, GATT_TX_CHAR_UUID_STR, InitiatorHandshake, MSG_ERROR, MSG_NOISE_RPC,
    RPC_ARM_SPAKE2, RPC_BACKUP_EXPORT, RPC_BACKUP_IMPORT, RPC_CTAP2_CBOR, RPC_GET_INFO,
    RPC_OATH_OP, RPC_PQ_OP, RPC_SET_RECOVERY_SEED, SessionKeys, chunk_message,
    decode_rpc_response, device_id4, encode_rpc_request,
    pq::{
        MLDSA44_PK_LEN, PQ_OP_GET_ALGS, PQ_OP_GET_ASSERTION, PQ_OP_MAKE_CREDENTIAL,
    },
    sha256,
    spake2::{Spake2Initiator, spake2_derive_verifier},
    x25519_public_from_secret,
};
use futures::StreamExt;
use rand_core::{OsRng, RngCore};
use tokio::sync::{Mutex, OnceCell};
use uuid::Uuid;

static BLE_MANAGER: OnceCell<Manager> = OnceCell::const_new();

async fn shared_ble_manager() -> Result<&'static Manager> {
    BLE_MANAGER
        .get_or_try_init(|| async { Manager::new().await.map_err(Into::into) })
        .await
}

use crate::keystore::{
    DEFAULT_SECRET_ID, LoadedPairing, PairingMetadata, SecretStore, save_pairing,
};
use crate::usb::SPAKE2_DEFAULT_SALT;

async fn connect_raw_gatt(
    target_addr: Option<&str>,
    target_did4: Option<[u8; 4]>,
) -> Result<(
    Peripheral,
    btleplug::api::Characteristic,
    btleplug::api::Characteristic,
    std::pin::Pin<Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>>,
)> {
    let manager = shared_ble_manager().await?;
    let adapters = manager.adapters().await?;
    let adapter = adapters
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("No Bluetooth adapter found"))?;

    let service_uuid = Uuid::parse_str(GATT_SERVICE_UUID_STR)?;
    let rx_uuid = Uuid::parse_str(GATT_RX_CHAR_UUID_STR)?;
    let tx_uuid = Uuid::parse_str(GATT_TX_CHAR_UUID_STR)?;

    let _ = adapter
        .start_scan(ScanFilter {
            services: vec![service_uuid],
        })
        .await;
    let _ = adapter.start_scan(ScanFilter::default()).await;

    let mut target: Option<Peripheral> = None;
    for _ in 0..30 {
        let peripherals = adapter.peripherals().await?;
        for p in peripherals {
            if let Ok(Some(props)) = p.properties().await {
                let did_match = target_did4.is_some_and(|want| {
                    props
                        .manufacturer_data
                        .get(&BLE_MFG_COMPANY_ID)
                        .is_some_and(|b| {
                            b.len() >= 6 && b[0..2] == BLE_MFG_MAGIC && b[2..6] == want
                        })
                });
                let name_match = props
                    .local_name
                    .as_deref()
                    .is_some_and(|n| n == BLE_DEVICE_NAME);
                let svc_match = props.services.contains(&service_uuid);
                let addr_match = target_addr
                    .is_some_and(|a| p.address().to_string().eq_ignore_ascii_case(a));
                if did_match || svc_match || name_match || addr_match {
                    target = Some(p);
                    break;
                }
            }
        }
        if target.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let _ = adapter.stop_scan().await;

    let peripheral = target.ok_or_else(|| {
        anyhow!(
            "Could not find BLE peripheral '{}' ({})",
            BLE_DEVICE_NAME,
            target_addr.unwrap_or("any")
        )
    })?;

    if !peripheral.is_connected().await? {
        peripheral.connect().await?;
    }
    peripheral.discover_services().await?;

    let chars = peripheral.characteristics();
    let rx_char = chars
        .iter()
        .find(|c| c.uuid == rx_uuid)
        .cloned()
        .ok_or_else(|| anyhow!("RX characteristic not found"))?;
    let tx_char = chars
        .iter()
        .find(|c| c.uuid == tx_uuid)
        .cloned()
        .ok_or_else(|| anyhow!("TX characteristic not found"))?;

    let tx_stream = peripheral.notifications().await?;
    peripheral.subscribe(&tx_char).await?;
    Ok((peripheral, rx_char, tx_char, tx_stream))
}

async fn send_chunked(
    peripheral: &Peripheral,
    rx_char: &btleplug::api::Characteristic,
    chunk_size: usize,
    msg: &[u8],
) -> Result<()> {
    for chunk in chunk_message(msg, chunk_size) {
        peripheral
            .write(rx_char, &chunk, WriteType::WithResponse)
            .await?;
    }
    Ok(())
}

async fn recv_chunked(
    tx_stream: &mut std::pin::Pin<
        Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>,
    >,
    reassembler: &mut ChunkReassembler,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("Timed out waiting for BLE response");
        }
        let next = tokio::time::timeout(rem, tx_stream.next())
            .await
            .map_err(|_| anyhow!("Timed out waiting for BLE notification"))?;
        let Some(notif) = next else {
            bail!("BLE notification stream closed");
        };
        if let Ok(Some(full)) = reassembler.push_chunk(&notif.value) {
            return Ok(full);
        }
    }
}

/// Performs BLE-only RFC 9383 SPAKE2+ pairing using a one-time code, saving secret in `store`.
pub async fn ble_spake2_pair(
    code: &str,
    config_path: &Path,
    store: &dyn SecretStore,
    chunk_size: usize,
) -> Result<LoadedPairing> {
    let (w0, w1, _l) = spake2_derive_verifier(code.as_bytes(), SPAKE2_DEFAULT_SALT);

    let mut host_secret = [0u8; 32];
    OsRng.fill_bytes(&mut host_secret);
    let host_pub = x25519_public_from_secret(&host_secret);

    let (peripheral, rx_char, tx_char, mut tx_stream) = connect_raw_gatt(None, None).await?;
    let mut reassembler = ChunkReassembler::new();
    let cs = chunk_size.clamp(20, 240);

    let (init, msg1) = Spake2Initiator::start(w0, w1, &mut OsRng);
    if let Err(e) = send_chunked(&peripheral, &rx_char, cs, &msg1).await {
        let _ = peripheral.unsubscribe(&tx_char).await;
        let _ = peripheral.disconnect().await;
        return Err(e);
    }
    let msg2 = match recv_chunked(&mut tx_stream, &mut reassembler, Duration::from_secs(10)).await {
        Ok(m) => m,
        Err(e) => {
            let _ = peripheral.unsubscribe(&tx_char).await;
            let _ = peripheral.disconnect().await;
            return Err(e);
        }
    };
    if msg2.first() == Some(&MSG_ERROR) {
        let _ = peripheral.unsubscribe(&tx_char).await;
        let _ = peripheral.disconnect().await;
        bail!(
            "Dongle rejected SPAKE2+ start with error 0x{:02x} (arm a one-time code first)",
            msg2.get(1).copied().unwrap_or(0)
        );
    }

    let (pair_key, msg3) = match init.handle_resp(&msg2, &host_pub) {
        Ok(v) => v,
        Err(_) => {
            let _ = peripheral.unsubscribe(&tx_char).await;
            let _ = peripheral.disconnect().await;
            bail!("SPAKE2+ verification failed (wrong pairing code?)");
        }
    };
    if let Err(e) = send_chunked(&peripheral, &rx_char, cs, &msg3).await {
        let _ = peripheral.unsubscribe(&tx_char).await;
        let _ = peripheral.disconnect().await;
        return Err(e);
    }
    let msg4 = match recv_chunked(&mut tx_stream, &mut reassembler, Duration::from_secs(10)).await {
        Ok(m) => m,
        Err(e) => {
            let _ = peripheral.unsubscribe(&tx_char).await;
            let _ = peripheral.disconnect().await;
            return Err(e);
        }
    };
    let _ = peripheral.unsubscribe(&tx_char).await;
    let _ = peripheral.disconnect().await;

    if msg4.first() == Some(&MSG_ERROR) {
        bail!(
            "Dongle rejected SPAKE2+ finish with error 0x{:02x}",
            msg4.get(1).copied().unwrap_or(0)
        );
    }
    let (dongle_pub, addr_le) = pair_key
        .open_ok(&msg4)
        .map_err(|_| anyhow!("Failed to decrypt SPAKE2+ pairing confirmation"))?;

    let did = device_id4(&addr_le);
    let ble_addr = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        addr_le[5], addr_le[4], addr_le[3], addr_le[2], addr_le[1], addr_le[0]
    );
    let meta = PairingMetadata {
        host_static_pub_hex: hex::encode(host_pub),
        dongle_static_pub_hex: hex::encode(dongle_pub),
        dongle_ble_addr: ble_addr,
        dongle_did_hex: Some(hex::encode(did)),
        secret_key_id: DEFAULT_SECRET_ID.to_string(),
        secret_storage: store.backend_name().to_string(),
    };
    save_pairing(config_path, store, meta, &host_secret)
}

pub struct BleCompanionClient {
    peripheral: Peripheral,
    rx_char: btleplug::api::Characteristic,
    tx_char: btleplug::api::Characteristic,
    tx_stream: std::pin::Pin<Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>>,
    reassembler: ChunkReassembler,
    session: SessionKeys,
    next_req_id: u16,
    chunk_size: usize,
}

impl BleCompanionClient {
    pub async fn connect(pairing: &LoadedPairing, chunk_size: usize) -> Result<Self> {
        let (peripheral, rx_char, tx_char, mut tx_stream) =
            connect_raw_gatt(Some(&pairing.meta.dongle_ble_addr), pairing.dongle_did4()).await?;
        let mut reassembler = ChunkReassembler::new();
        let cs = chunk_size.clamp(20, 240);

        let (handshake, msg1) =
            InitiatorHandshake::start(pairing.host_secret(), pairing.dongle_pub(), &mut OsRng);

        if let Err(e) = send_chunked(&peripheral, &rx_char, cs, &msg1).await {
            let _ = peripheral.unsubscribe(&tx_char).await;
            let _ = peripheral.disconnect().await;
            return Err(e);
        }
        let msg2 =
            match recv_chunked(&mut tx_stream, &mut reassembler, Duration::from_secs(10)).await {
                Ok(m) => m,
                Err(e) => {
                    let _ = peripheral.unsubscribe(&tx_char).await;
                    let _ = peripheral.disconnect().await;
                    return Err(e);
                }
            };
        if msg2.first() == Some(&MSG_ERROR) {
            let _ = peripheral.unsubscribe(&tx_char).await;
            let _ = peripheral.disconnect().await;
            bail!(
                "Dongle rejected Noise_XXhfs handshake with error 0x{:02x}",
                msg2.get(1).copied().unwrap_or(0)
            );
        }
        let session = match handshake.finish(&msg2) {
            Ok(s) => s,
            Err(_) => {
                let _ = peripheral.unsubscribe(&tx_char).await;
                let _ = peripheral.disconnect().await;
                bail!("Noise_XXhfs handshake authentication failed");
            }
        };

        Ok(Self {
            peripheral,
            rx_char,
            tx_char,
            tx_stream,
            reassembler,
            session,
            next_req_id: 1,
            chunk_size: cs,
        })
    }

    pub async fn rpc_call(&mut self, opcode: u8, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1);
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        if nonce == [0u8; 8] {
            nonce[0] = 1;
        }

        let plain = encode_rpc_request(opcode, req_id, &nonce, payload);
        let ct = self
            .session
            .encrypt_frame(&plain)
            .map_err(|_| anyhow!("encrypt_frame failed"))?;
        let mut outer = Vec::with_capacity(1 + ct.len());
        outer.push(MSG_NOISE_RPC);
        outer.extend_from_slice(&ct);

        send_chunked(&self.peripheral, &self.rx_char, self.chunk_size, &outer).await?;
        let resp_outer = recv_chunked(
            &mut self.tx_stream,
            &mut self.reassembler,
            Duration::from_secs(20),
        )
        .await?;
        if resp_outer.first() != Some(&MSG_NOISE_RPC) {
            bail!("Unexpected outer BLE frame: 0x{:02x?}", resp_outer.get(..2));
        }
        let resp_plain = self
            .session
            .decrypt_frame(&resp_outer[1..])
            .map_err(|_| anyhow!("decrypt_frame failed"))?;
        let (rop, rid, status, rpayload) =
            decode_rpc_response(&resp_plain).map_err(|_| anyhow!("invalid RPC response"))?;
        if rop != opcode || rid != req_id {
            bail!("Mismatched RPC response opcode/id");
        }
        Ok((status, rpayload.to_vec()))
    }

    pub async fn get_info(&mut self) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_GET_INFO, &[]).await?;
        if st != 0 {
            bail!("GetInfo failed with status 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn ctap2_cbor(&mut self, cbor_cmd: &[u8]) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_CTAP2_CBOR, cbor_cmd).await?;
        if st != 0 {
            bail!("CTAP2 RPC failed with status 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn oath_op(&mut self, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        self.rpc_call(RPC_OATH_OP, payload).await
    }

    pub async fn backup_export(&mut self) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_BACKUP_EXPORT, &[]).await?;
        if st != 0 {
            bail!("BackupExport failed: 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn backup_import(&mut self, envelope: &[u8]) -> Result<()> {
        let (st, _) = self.rpc_call(RPC_BACKUP_IMPORT, envelope).await?;
        if st != 0 {
            bail!("BackupImport failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn set_recovery_seed(&mut self, master_seed: &[u8; 32]) -> Result<()> {
        let (st, _) = self.rpc_call(RPC_SET_RECOVERY_SEED, master_seed).await?;
        if st != 0 {
            bail!("SetRecoverySeed failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn arm_spake2(&mut self, code: &str) -> Result<()> {
        let (w0, _w1, l_bytes) = spake2_derive_verifier(code.as_bytes(), SPAKE2_DEFAULT_SALT);
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&w0);
        payload.extend_from_slice(&l_bytes);
        let (st, _) = self.rpc_call(RPC_ARM_SPAKE2, &payload).await?;
        if st != 0 {
            bail!("ArmSpake2 failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn pq_get_algs(&mut self) -> Result<Vec<i16>> {
        let (st, data) = self.rpc_call(RPC_PQ_OP, &[PQ_OP_GET_ALGS]).await?;
        if st != 0 || data.is_empty() {
            bail!("PQ GetAlgs failed: status=0x{:02x}", st);
        }
        let count = data[0] as usize;
        let mut algs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 1 + i * 2;
            if off + 2 <= data.len() {
                algs.push(i16::from_be_bytes([data[off], data[off + 1]]));
            }
        }
        Ok(algs)
    }

    pub async fn pq_make_credential(&mut self, rp_id: &str) -> Result<([u8; 48], Vec<u8>)> {
        let rp_id_hash = sha256(rp_id.as_bytes());
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut req = Vec::with_capacity(1 + 32 + 16);
        req.push(PQ_OP_MAKE_CREDENTIAL);
        req.extend_from_slice(&rp_id_hash);
        req.extend_from_slice(&nonce);

        let (st, data) = self.rpc_call(RPC_PQ_OP, &req).await?;
        if st != 0 || data.len() != 48 + MLDSA44_PK_LEN {
            bail!(
                "PQ MakeCredential failed: status=0x{:02x} len={}",
                st,
                data.len()
            );
        }
        let cred_id: [u8; 48] = data[0..48].try_into().unwrap();
        Ok((cred_id, data[48..].to_vec()))
    }

    pub async fn pq_get_assertion(
        &mut self,
        rp_id: &str,
        cred_id: &[u8; 48],
        client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let rp_id_hash = sha256(rp_id.as_bytes());
        let mut req = Vec::with_capacity(1 + 32 + 48 + 32);
        req.push(PQ_OP_GET_ASSERTION);
        req.extend_from_slice(&rp_id_hash);
        req.extend_from_slice(cred_id);
        req.extend_from_slice(client_data_hash);

        let (st, data) = self.rpc_call(RPC_PQ_OP, &req).await?;
        if st != 0 || data.len() != companion_proto::pq::MLDSA44_SIG_LEN {
            bail!(
                "PQ GetAssertion failed: status=0x{:02x} len={}",
                st,
                data.len()
            );
        }
        Ok(data)
    }

    pub async fn disconnect(self) -> Result<()> {
        let _ = self.peripheral.unsubscribe(&self.tx_char).await;
        let _ = self.peripheral.disconnect().await;
        Ok(())
    }
}

struct ActiveLink {
    client: BleCompanionClient,
    last_used: Instant,
}

/// Multiplexed BLE session manager with idle-release and automatic reconnect-on-drop.
///
/// The mutex is ONLY held during actual BLE wire round-trips — NEVER during human approval waits.
pub struct HubEngine {
    pairing: LoadedPairing,
    chunk_size: usize,
    idle_release: Duration,
    link: Arc<Mutex<Option<ActiveLink>>>,
}

impl HubEngine {
    pub fn new(pairing: LoadedPairing, chunk_size: usize, idle_release: Duration) -> Self {
        Self {
            pairing,
            chunk_size,
            idle_release,
            link: Arc::new(Mutex::new(None)),
        }
    }

    pub fn pairing_meta(&self) -> &PairingMetadata {
        &self.pairing.meta
    }

    pub fn idle_release_secs(&self) -> u64 {
        self.idle_release.as_secs()
    }

    pub async fn is_connected(&self) -> bool {
        self.link.lock().await.is_some()
    }

    /// Spawns a background task that releases the single BLE slot after `idle_release` of inactivity.
    pub fn spawn_idle_watchdog(&self) -> tokio::task::JoinHandle<()> {
        let link = Arc::clone(&self.link);
        let idle = self.idle_release;
        tokio::spawn(async move {
            if idle.is_zero() {
                return;
            }
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let stale = {
                    let mut guard = link.lock().await;
                    if let Some(active) = guard.as_ref()
                        && active.last_used.elapsed() >= idle
                    {
                        guard.take()
                    } else {
                        None
                    }
                };
                if let Some(old) = stale {
                    let _ = old.client.disconnect().await;
                    println!(
                        "[BLE] Released idle BLE connection after {}s (slot free for other paired devices).",
                        idle.as_secs()
                    );
                }
            }
        })
    }

    /// Executes one authenticated RPC call, automatically connecting or reconnecting once on failure.
    pub async fn rpc_call(&self, opcode: u8, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut guard = self.link.lock().await;
        if let Some(active) = guard.as_mut() {
            match active.client.rpc_call(opcode, payload).await {
                Ok(res) => {
                    active.last_used = Instant::now();
                    return Ok(res);
                }
                Err(e) => {
                    eprintln!("[BLE] Session dropped ({e:#}); reconnecting...");
                    let old = guard.take().unwrap();
                    let _ = old.client.disconnect().await;
                }
            }
        }

        let mut client = BleCompanionClient::connect(&self.pairing, self.chunk_size).await?;
        let res = client.rpc_call(opcode, payload).await?;
        *guard = Some(ActiveLink {
            client,
            last_used: Instant::now(),
        });
        Ok(res)
    }

    pub async fn get_info(&self) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_GET_INFO, &[]).await?;
        if st != 0 {
            bail!("GetInfo failed: 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn ctap2_cbor(&self, cbor_cmd: &[u8]) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_CTAP2_CBOR, cbor_cmd).await?;
        if st != 0 {
            bail!("CTAP2 RPC failed: 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn oath_op(&self, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        self.rpc_call(RPC_OATH_OP, payload).await
    }

    pub async fn backup_export(&self) -> Result<Vec<u8>> {
        let (st, data) = self.rpc_call(RPC_BACKUP_EXPORT, &[]).await?;
        if st != 0 {
            bail!("BackupExport failed: 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn backup_import(&self, envelope: &[u8]) -> Result<()> {
        let (st, _) = self.rpc_call(RPC_BACKUP_IMPORT, envelope).await?;
        if st != 0 {
            bail!("BackupImport failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn set_recovery_seed(&self, seed: &[u8; 32]) -> Result<()> {
        let (st, _) = self.rpc_call(RPC_SET_RECOVERY_SEED, seed).await?;
        if st != 0 {
            bail!("SetRecoverySeed failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn arm_spake2(&self, code: &str) -> Result<()> {
        let (w0, _w1, l_bytes) = spake2_derive_verifier(code.as_bytes(), SPAKE2_DEFAULT_SALT);
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&w0);
        payload.extend_from_slice(&l_bytes);
        let (st, _) = self.rpc_call(RPC_ARM_SPAKE2, &payload).await?;
        if st != 0 {
            bail!("ArmSpake2 failed: 0x{:02x}", st);
        }
        Ok(())
    }

    pub async fn pq_get_algs(&self) -> Result<Vec<i16>> {
        let (st, data) = self.rpc_call(RPC_PQ_OP, &[PQ_OP_GET_ALGS]).await?;
        if st != 0 || data.is_empty() {
            bail!("PQ GetAlgs failed: 0x{:02x}", st);
        }
        let count = data[0] as usize;
        let mut algs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 1 + i * 2;
            if off + 2 <= data.len() {
                algs.push(i16::from_be_bytes([data[off], data[off + 1]]));
            }
        }
        Ok(algs)
    }

    pub async fn pq_make_credential(&self, rp_id: &str) -> Result<([u8; 48], Vec<u8>)> {
        let rp_id_hash = sha256(rp_id.as_bytes());
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut req = Vec::with_capacity(1 + 32 + 16);
        req.push(PQ_OP_MAKE_CREDENTIAL);
        req.extend_from_slice(&rp_id_hash);
        req.extend_from_slice(&nonce);

        let (st, data) = self.rpc_call(RPC_PQ_OP, &req).await?;
        if st != 0 || data.len() != 48 + MLDSA44_PK_LEN {
            bail!("PQ MakeCredential failed: 0x{:02x}", st);
        }
        let cred_id: [u8; 48] = data[0..48].try_into().unwrap();
        Ok((cred_id, data[48..].to_vec()))
    }

    pub async fn pq_get_assertion(
        &self,
        rp_id: &str,
        cred_id: &[u8; 48],
        client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let rp_id_hash = sha256(rp_id.as_bytes());
        let mut req = Vec::with_capacity(1 + 32 + 48 + 32);
        req.push(PQ_OP_GET_ASSERTION);
        req.extend_from_slice(&rp_id_hash);
        req.extend_from_slice(cred_id);
        req.extend_from_slice(client_data_hash);

        let (st, data) = self.rpc_call(RPC_PQ_OP, &req).await?;
        if st != 0 || data.len() != companion_proto::pq::MLDSA44_SIG_LEN {
            bail!("PQ GetAssertion failed: 0x{:02x}", st);
        }
        Ok(data)
    }

    pub async fn disconnect_now(&self) {
        let old = {
            let mut guard = self.link.lock().await;
            guard.take()
        };
        if let Some(old) = old {
            let _ = old.client.disconnect().await;
        }
    }
}
