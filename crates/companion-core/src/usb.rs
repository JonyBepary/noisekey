//! USB CTAPHID vendor commands for commissioning (USB TOFU pairing, SPAKE2+ arm, BIP39 seed).

use std::path::Path;

use anyhow::{Context, Result, bail};
use companion_proto::{
    USB_VENDOR_CMD_ARM_SPAKE2, USB_VENDOR_CMD_PAIR_TOFU, USB_VENDOR_CMD_SET_SEED, device_id4,
    spake2::spake2_derive_verifier, x25519_public_from_secret,
};
use hidapi::HidApi;
use rand_core::{OsRng, RngCore};

use crate::keystore::{
    DEFAULT_SECRET_ID, LoadedPairing, PairingMetadata, SecretStore, save_pairing,
};

pub const USB_VID: u16 = 0x18D1;
pub const USB_PID: u16 = 0x0239;
pub const SPAKE2_DEFAULT_SALT: &[u8] = b"OpenSK-BLE-SPAKE2-v1";

fn usb_send_vendor_cmd(payload: &[u8]) -> Result<Vec<u8>> {
    let api = HidApi::new().context("Failed to initialize hidapi")?;
    let dev = api.open(USB_VID, USB_PID).context(
        "Could not open OpenSK-BLE USB device (18d1:0239). Plug in the nice!nano over USB.",
    )?;

    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let mut init_pkt = [0u8; 65];
    init_pkt[0] = 0x00;
    init_pkt[1..5].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    init_pkt[5] = 0x86;
    init_pkt[6] = 0x00;
    init_pkt[7] = 0x08;
    init_pkt[8..16].copy_from_slice(&nonce);
    dev.write(&init_pkt).context("USB CTAPHID_INIT write failed")?;

    let mut resp = [0u8; 64];
    let n = dev
        .read_timeout(&mut resp, 3000)
        .context("USB CTAPHID_INIT read failed")?;
    if n < 19 || resp[4] != 0x86 {
        bail!("Unexpected CTAPHID_INIT response: {:02x?}", &resp[..n]);
    }
    let cid = [resp[15], resp[16], resp[17], resp[18]];

    let len = payload.len();
    let mut first = [0u8; 65];
    first[0] = 0x00;
    first[1..5].copy_from_slice(&cid);
    first[5] = 0x90;
    first[6] = ((len >> 8) & 0xFF) as u8;
    first[7] = (len & 0xFF) as u8;
    let first_take = len.min(57);
    first[8..8 + first_take].copy_from_slice(&payload[..first_take]);
    dev.write(&first).context("USB vendor cmd write failed")?;

    let mut off = first_take;
    let mut seq = 0u8;
    while off < len {
        let mut cont = [0u8; 65];
        cont[0] = 0x00;
        cont[1..5].copy_from_slice(&cid);
        cont[5] = seq;
        let take = (len - off).min(59);
        cont[6..6 + take].copy_from_slice(&payload[off..off + take]);
        dev.write(&cont)
            .context("USB vendor cmd continuation write failed")?;
        off += take;
        seq = seq.wrapping_add(1);
    }

    let mut out = Vec::new();
    let mut expected_len = 0usize;
    loop {
        let n = dev
            .read_timeout(&mut resp, 5000)
            .context("USB vendor cmd read failed")?;
        if n < 7 {
            bail!("Short USB HID packet ({n} bytes)");
        }
        if resp[4] == 0xBB {
            continue;
        }
        if resp[4] == 0x90 {
            expected_len = ((resp[5] as usize) << 8) | (resp[6] as usize);
            let take = expected_len.min(57);
            out.extend_from_slice(&resp[7..7 + take]);
            if out.len() >= expected_len {
                break;
            }
        } else if resp[4] & 0x80 == 0 && !out.is_empty() {
            let take = (expected_len - out.len()).min(59);
            out.extend_from_slice(&resp[5..5 + take]);
            if out.len() >= expected_len {
                break;
            }
        } else {
            bail!("Unexpected USB response cmd=0x{:02x}", resp[4]);
        }
    }
    out.truncate(expected_len);
    Ok(out)
}

/// Performs one-time USB TOFU pairing (`0x41`), storing the host static secret inside `store`
/// and non-secret metadata in `config_path`.
pub fn usb_tofu_pair(config_path: &Path, store: &dyn SecretStore) -> Result<LoadedPairing> {
    let mut host_secret = [0u8; 32];
    OsRng.fill_bytes(&mut host_secret);
    let host_pub = x25519_public_from_secret(&host_secret);

    let mut req = Vec::with_capacity(33);
    req.push(USB_VENDOR_CMD_PAIR_TOFU);
    req.extend_from_slice(&host_pub);
    let resp = usb_send_vendor_cmd(&req)?;

    if resp.len() != 39 || resp[0] != 0x00 {
        bail!(
            "Dongle rejected USB TOFU pairing: len={} status=0x{:02x}",
            resp.len(),
            resp.first().copied().unwrap_or(0xFF)
        );
    }

    let dongle_pub: [u8; 32] = resp[1..33].try_into().unwrap();
    let addr_le: [u8; 6] = resp[33..39].try_into().unwrap();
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

/// Arms a single-use RFC 9383 SPAKE2+ verifier over USB (`0x42`).
pub fn usb_arm_spake2(code: &str) -> Result<()> {
    let (w0, _w1, l_bytes) = spake2_derive_verifier(code.as_bytes(), SPAKE2_DEFAULT_SALT);
    let mut req = Vec::with_capacity(65);
    req.push(USB_VENDOR_CMD_ARM_SPAKE2);
    req.extend_from_slice(&w0);
    req.extend_from_slice(&l_bytes);
    let resp = usb_send_vendor_cmd(&req)?;
    if resp.first().copied() != Some(0x00) {
        bail!("Dongle rejected USB SPAKE2+ arm: {:02x?}", resp);
    }
    Ok(())
}

/// Provisions a 32-byte BIP39-derived master recovery seed over USB (`0x43`).
pub fn usb_set_recovery_seed(master_seed: &[u8; 32]) -> Result<()> {
    let mut req = Vec::with_capacity(33);
    req.push(USB_VENDOR_CMD_SET_SEED);
    req.extend_from_slice(master_seed);
    let resp = usb_send_vendor_cmd(&req)?;
    if resp.first().copied() != Some(0x00) {
        bail!("Dongle rejected USB recovery seed: {:02x?}", resp);
    }
    Ok(())
}
