//! Non-blocking Linux `/dev/uhid` virtual CTAPHID FIDO2 bridge with full channel state machine:
//! - `CTAPHID_INIT (0x86)`, `PING (0x81)`, `WINK (0x88)`, `CBOR (0x90)`
//! - `CTAPHID_CANCEL (0x91)`: immediately cancels an in-flight approval prompt (`0x2D`)
//! - `CTAPHID_ERROR (BUSY = 0x06)`: immediately rejects overlapping signing transactions
//! - `CTAPHID_KEEPALIVE (0xBB)`: emitted every 100ms while waiting for approval or BLE reconnect

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use companion_core::approval::{ApprovalPrompt, parse_ctap2_summary};
use companion_core::ipc_types::{AuditEntry, PrivilegeTier};
use tokio::sync::{Mutex, oneshot};

use crate::ipc::DaemonContext;

const UHID_DESTROY: u32 = 1;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const BUS_USB: u16 = 0x0003;
const UHID_DATA_MAX: usize = 4096;
const UHID_EVENT_MAX: usize = 4380;

const CTAP_HID_REPORT_DESC: &[u8] = &[
    0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75,
    0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95,
    0x40, 0x91, 0x02, 0xC0,
];

pub const CTAPHID_PING: u8 = 0x81;
pub const CTAPHID_INIT: u8 = 0x86;
pub const CTAPHID_WINK: u8 = 0x88;
pub const CTAPHID_CBOR: u8 = 0x90;
pub const CTAPHID_CANCEL: u8 = 0x91;
pub const CTAPHID_KEEPALIVE: u8 = 0xBB;
pub const CTAPHID_ERROR: u8 = 0xBF;

pub const CTAPHID_ERR_INVALID_CMD: u8 = 0x01;
pub const CTAPHID_ERR_INVALID_LEN: u8 = 0x03;
pub const CTAPHID_ERR_CHANNEL_BUSY: u8 = 0x06;
pub const CTAPHID_ERR_OTHER: u8 = 0x7F;

pub const KEEPALIVE_PROCESSING: u8 = 0x01;
pub const KEEPALIVE_UPNEEDED: u8 = 0x02;
pub const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;
pub const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2D;

struct UhidHandle {
    file: File,
}

impl UhidHandle {
    fn create() -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open("/dev/uhid")
            .context("Failed to open /dev/uhid (install udev rule via deploy/install-linux.sh)")?;

        let mut ev =
            vec![0u8; 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + CTAP_HID_REPORT_DESC.len()];
        ev[0..4].copy_from_slice(&UHID_CREATE2.to_le_bytes());
        let name = b"OpenSK-BLE Virtual FIDO2 Key";
        ev[4..4 + name.len()].copy_from_slice(name);
        let phys = b"ble/opensk-ble";
        ev[132..132 + phys.len()].copy_from_slice(phys);
        let uniq = b"opensk-ble-01";
        ev[196..196 + uniq.len()].copy_from_slice(uniq);
        ev[260..262].copy_from_slice(&(CTAP_HID_REPORT_DESC.len() as u16).to_le_bytes());
        ev[262..264].copy_from_slice(&BUS_USB.to_le_bytes());
        ev[264..268].copy_from_slice(&0x18D1u32.to_le_bytes());
        ev[268..272].copy_from_slice(&0x023Au32.to_le_bytes());
        ev[272..276].copy_from_slice(&1u32.to_le_bytes());
        ev[276..280].copy_from_slice(&0u32.to_le_bytes());
        ev[280..280 + CTAP_HID_REPORT_DESC.len()].copy_from_slice(CTAP_HID_REPORT_DESC);

        file.write_all(&ev).context("UHID_CREATE2 write failed")?;
        Ok(Self { file })
    }

    fn write_input_report(&mut self, report: &[u8]) -> io::Result<()> {
        let mut ev = Vec::with_capacity(4 + 2 + report.len());
        ev.extend_from_slice(&UHID_INPUT2.to_le_bytes());
        ev.extend_from_slice(&(report.len() as u16).to_le_bytes());
        ev.extend_from_slice(report);
        self.file.write_all(&ev)
    }

    fn try_read_output(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = [0u8; UHID_EVENT_MAX];
        match self.file.read(&mut buf) {
            Ok(n) if n >= 4 => {
                let ev_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                if ev_type == UHID_OUTPUT && n >= 4 + UHID_DATA_MAX + 2 {
                    let size = u16::from_le_bytes([
                        buf[4 + UHID_DATA_MAX],
                        buf[4 + UHID_DATA_MAX + 1],
                    ]) as usize;
                    let take = size.min(UHID_DATA_MAX);
                    return Ok(Some(buf[4..4 + take].to_vec()));
                }
                Ok(None)
            }
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Drop for UhidHandle {
    fn drop(&mut self) {
        let _ = self.file.write_all(&UHID_DESTROY.to_le_bytes());
    }
}

struct PendingMsg {
    cmd: u8,
    expected_len: usize,
    next_seq: u8,
    buf: Vec<u8>,
}

/// Tracks the single active CTAPHID transaction (for `BUSY` detection and `CTAPHID_CANCEL`).
pub struct ActiveTransaction {
    pub cid: [u8; 4],
    pub cancel_tx: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
pub struct TransactionTracker {
    active: Option<ActiveTransaction>,
}

impl TransactionTracker {
    /// Attempts to begin a transaction on `cid`. Returns `Err(())` (`CHANNEL_BUSY`) if another is active.
    pub fn try_begin(&mut self, cid: [u8; 4]) -> Result<oneshot::Receiver<()>, ()> {
        if self.active.is_some() {
            return Err(());
        }
        let (tx, rx) = oneshot::channel();
        self.active = Some(ActiveTransaction {
            cid,
            cancel_tx: Some(tx),
        });
        Ok(rx)
    }

    /// Cancels an active transaction matching `cid` (used by `CTAPHID_CANCEL`).
    pub fn cancel(&mut self, cid: [u8; 4]) -> bool {
        if let Some(active) = self.active.as_mut()
            && active.cid == cid
        {
            if let Some(tx) = active.cancel_tx.take() {
                let _ = tx.send(());
            }
            return true;
        }
        false
    }

    pub fn finish(&mut self, cid: [u8; 4]) {
        if self.active.as_ref().is_some_and(|a| a.cid == cid) {
            self.active = None;
        }
    }
}

pub async fn run_uhid_loop(ctx: Arc<DaemonContext>) -> Result<()> {
    let uhid = Arc::new(Mutex::new(UhidHandle::create()?));
    let tracker = Arc::new(Mutex::new(TransactionTracker::default()));

    println!("[UHID] Virtual FIDO2 device /dev/uhid active (18D1:023A, CANCEL/BUSY enabled).");

    let mut next_cid: u32 = 0x0100_0001;
    let mut pending: HashMap<[u8; 4], PendingMsg> = HashMap::new();

    loop {
        let maybe_data = {
            let mut guard = uhid.lock().await;
            guard.try_read_output()
        };

        match maybe_data {
            Ok(Some(data)) => {
                let pkt = if data.len() == 65 && data[0] == 0x00 {
                    &data[1..65]
                } else if data.len() >= 64 {
                    &data[..64]
                } else {
                    continue;
                };
                let cid: [u8; 4] = pkt[0..4].try_into().unwrap();
                let cmd_or_seq = pkt[4];

                if cmd_or_seq == CTAPHID_CANCEL {
                    pending.remove(&cid);
                    let cancelled = tracker.lock().await.cancel(cid);
                    if cancelled {
                        println!("[UHID] CTAPHID_CANCEL received for CID {}", hex::encode(cid));
                    }
                    continue;
                }

                if cmd_or_seq & 0x80 != 0 {
                    let expected_len = ((pkt[5] as usize) << 8) | (pkt[6] as usize);
                    let take = expected_len.min(57);
                    let mut buf = Vec::with_capacity(expected_len);
                    buf.extend_from_slice(&pkt[7..7 + take]);
                    if buf.len() >= expected_len {
                        dispatch_uhid_msg(
                            Arc::clone(&uhid),
                            Arc::clone(&ctx),
                            Arc::clone(&tracker),
                            &mut next_cid,
                            cid,
                            cmd_or_seq,
                            buf,
                        )
                        .await?;
                    } else {
                        pending.insert(
                            cid,
                            PendingMsg {
                                cmd: cmd_or_seq,
                                expected_len,
                                next_seq: 0,
                                buf,
                            },
                        );
                    }
                } else if let Some(mut msg) = pending.remove(&cid)
                    && cmd_or_seq == msg.next_seq
                {
                    let rem = msg.expected_len - msg.buf.len();
                    let take = rem.min(59);
                    msg.buf.extend_from_slice(&pkt[5..5 + take]);
                    msg.next_seq = msg.next_seq.wrapping_add(1);
                    if msg.buf.len() >= msg.expected_len {
                        dispatch_uhid_msg(
                            Arc::clone(&uhid),
                            Arc::clone(&ctx),
                            Arc::clone(&tracker),
                            &mut next_cid,
                            cid,
                            msg.cmd,
                            msg.buf,
                        )
                        .await?;
                    } else {
                        pending.insert(cid, msg);
                    }
                }
            }
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(e) => {
                eprintln!("[UHID] Read error: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

async fn dispatch_uhid_msg(
    uhid: Arc<Mutex<UhidHandle>>,
    ctx: Arc<DaemonContext>,
    tracker: Arc<Mutex<TransactionTracker>>,
    next_cid: &mut u32,
    cid: [u8; 4],
    cmd: u8,
    payload: Vec<u8>,
) -> Result<()> {
    match cmd {
        CTAPHID_INIT => {
            if payload.len() < 8 {
                send_response(&uhid, cid, CTAPHID_ERROR, &[CTAPHID_ERR_INVALID_LEN]).await?;
                return Ok(());
            }
            let new_cid = next_cid.to_be_bytes();
            *next_cid = next_cid.wrapping_add(1);
            let mut resp = Vec::with_capacity(17);
            resp.extend_from_slice(&payload[..8]);
            resp.extend_from_slice(&new_cid);
            resp.push(2);
            resp.push(1);
            resp.push(0);
            resp.push(0);
            resp.push(0x05); // CAP_WINK | CAP_CBOR
            send_response(&uhid, cid, CTAPHID_INIT, &resp).await?;
        }
        CTAPHID_PING => {
            send_response(&uhid, cid, CTAPHID_PING, &payload).await?;
        }
        CTAPHID_WINK => {
            send_response(&uhid, cid, CTAPHID_WINK, &[]).await?;
        }
        CTAPHID_CBOR => {
            let Ok(cancel_rx) = tracker.lock().await.try_begin(cid) else {
                send_response(&uhid, cid, CTAPHID_ERROR, &[CTAPHID_ERR_CHANNEL_BUSY]).await?;
                return Ok(());
            };

            // Spawn CBOR execution so the UHID read loop stays responsive to CTAPHID_CANCEL & BUSY!
            tokio::spawn(async move {
                let res = run_cbor_transaction(&uhid, &ctx, cid, &payload, cancel_rx).await;
                if let Err(e) = res {
                    eprintln!("[UHID] Transaction error: {e:#}");
                }
                tracker.lock().await.finish(cid);
            });
        }
        _ => {
            send_response(&uhid, cid, CTAPHID_ERROR, &[CTAPHID_ERR_INVALID_CMD]).await?;
        }
    }
    Ok(())
}

async fn run_cbor_transaction(
    uhid: &Arc<Mutex<UhidHandle>>,
    ctx: &Arc<DaemonContext>,
    cid: [u8; 4],
    payload: &[u8],
    cancel_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let summary = parse_ctap2_summary(payload);

    if summary.requires_approval {
        let prompt = ApprovalPrompt {
            title: "OpenSK-BLE Passkey Approval".into(),
            operation: summary.op_name.to_string(),
            site: summary.rp_id.clone(),
            account: summary.user_name.clone(),
            caller: "Browser / OS (/dev/uhid)".into(),
        };

        let (inner_cancel_tx, inner_cancel_rx) = oneshot::channel();
        let approve_fut = ctx.approval.approve(prompt, inner_cancel_rx);
        tokio::pin!(approve_fut);
        tokio::pin!(cancel_rx);

        let mut cancelled_by_host = false;
        let approved = loop {
            tokio::select! {
                res = &mut approve_fut => {
                    break res;
                }
                _ = &mut cancel_rx => {
                    let _ = inner_cancel_tx.send(());
                    cancelled_by_host = true;
                    break false;
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    send_keepalive(uhid, cid, KEEPALIVE_UPNEEDED).await;
                }
            }
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        ctx.record_audit(&AuditEntry {
            timestamp_unix: now,
            peer_pid: 0,
            peer_exe: "/dev/uhid".into(),
            op: summary.op_name.into(),
            tier: PrivilegeTier::Tier1Privileged,
            approved,
            detail: summary.rp_id.clone().unwrap_or_default(),
        })
        .await;

        if cancelled_by_host {
            send_response(uhid, cid, CTAPHID_CBOR, &[CTAP2_ERR_KEEPALIVE_CANCEL]).await?;
            return Ok(());
        }
        if !approved {
            send_response(uhid, cid, CTAPHID_CBOR, &[CTAP2_ERR_OPERATION_DENIED]).await?;
            return Ok(());
        }
    }

    println!(
        "[UHID -> BLE] Forwarding {} (site={}, {} bytes)...",
        summary.op_name,
        summary.rp_id.as_deref().unwrap_or("-"),
        payload.len()
    );

    // Emit KEEPALIVE_PROCESSING every 100ms while cold BLE connect + Noise_XXhfs runs.
    let ble_fut = ctx.engine.ctap2_cbor(payload);
    tokio::pin!(ble_fut);
    let ble_res = loop {
        tokio::select! {
            res = &mut ble_fut => break res,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                send_keepalive(uhid, cid, KEEPALIVE_PROCESSING).await;
            }
        }
    };

    match ble_res {
        Ok(resp) => {
            println!(
                "[BLE -> UHID] {} done ({} bytes, status=0x{:02x})",
                summary.op_name,
                resp.len(),
                resp.first().copied().unwrap_or(0xFF)
            );
            send_response(uhid, cid, CTAPHID_CBOR, &resp).await?;
        }
        Err(e) => {
            eprintln!("[BLE -> UHID] Error: {e:#}");
            send_response(uhid, cid, CTAPHID_ERROR, &[CTAPHID_ERR_OTHER]).await?;
        }
    }
    Ok(())
}

async fn send_keepalive(uhid: &Arc<Mutex<UhidHandle>>, cid: [u8; 4], status: u8) {
    let mut pkt = [0u8; 64];
    pkt[0..4].copy_from_slice(&cid);
    pkt[4] = CTAPHID_KEEPALIVE;
    pkt[5] = 0x00;
    pkt[6] = 0x01;
    pkt[7] = status;
    let mut guard = uhid.lock().await;
    let _ = guard.write_input_report(&pkt);
}

async fn send_response(
    uhid: &Arc<Mutex<UhidHandle>>,
    cid: [u8; 4],
    cmd: u8,
    payload: &[u8],
) -> Result<()> {
    let mut guard = uhid.lock().await;
    let len = payload.len();
    let mut first = [0u8; 64];
    first[0..4].copy_from_slice(&cid);
    first[4] = cmd;
    first[5] = ((len >> 8) & 0xFF) as u8;
    first[6] = (len & 0xFF) as u8;
    let first_take = len.min(57);
    first[7..7 + first_take].copy_from_slice(&payload[..first_take]);
    guard.write_input_report(&first)?;

    let mut offset = first_take;
    let mut seq = 0u8;
    while offset < len {
        let mut cont = [0u8; 64];
        cont[0..4].copy_from_slice(&cid);
        cont[4] = seq;
        let take = (len - offset).min(59);
        cont[5..5 + take].copy_from_slice(&payload[offset..offset + take]);
        guard.write_input_report(&cont)?;
        offset += take;
        seq = seq.wrapping_add(1);
    }
    Ok(())
}
