//! Non-blocking background worker talking to `opensk-bled` via Unix-socket IPC (Linux)
//! or direct `companion-core` (macOS/Windows/fallback), so the GUI frame loop never blocks.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use anyhow::{Result, anyhow, bail};
use companion_core::ctap2::{PasskeyInventory, PinStatusInfo};
use companion_core::ipc_types::{
    AuditEntry, DaemonStatus, IpcRequest, IpcResponse, default_socket_path,
};
use companion_core::keystore::{OsKeyringStore, default_pairing_path};
use companion_core::otpauth::{build_ble_pairing_uri, generate_spake2_code_80bit};
use companion_core::usb::usb_tofu_pair;
use companion_proto::pq::{derive_master_seed_from_bip39, mldsa44_verify_assertion};
use companion_proto::sha256;
use craft_atomic::{NewFilePermissions, WriteOptions};
use rand_core::{OsRng, RngCore};

#[derive(Debug, Clone)]
pub struct DongleOverview {
    pub fw_major: u8,
    pub fw_minor: u8,
    pub paired_peers: u8,
    pub did: [u8; 4],
    pub pq_mldsa44: bool,
    pub spake2: bool,
    pub has_seed: bool,
    pub always_uv: bool,
    pub ble_addr: String,
    pub ctap_info_len: usize,
}

#[derive(Debug, Clone)]
pub struct OathItem {
    pub name: String,
    pub alg: String,
    pub digits: u8,
    pub code: Option<String>,
    pub computed_step: u64,
}

#[derive(Debug)]
pub enum BackendCmd {
    RefreshOverview,
    RefreshOathList,
    ComputeOathCode { name: String, digits: u8, period: u64 },
    AddOath { name: String, secret: Vec<u8>, digits: u8, sha256: bool },
    DeleteOath { name: String },
    ListPasskeys { pin: String },
    DeletePasskey { pin: String, cred_id_hex: String },
    RunPqSelfTest { rp_id: String },
    ArmSpake2Qr { did: [u8; 4] },
    UsbTofuPair,
    ExportBackupToPath { path: PathBuf },
    ImportBackupFromPath { path: PathBuf },
    ProvisionBip39Seed { mnemonic: String },
    SetPin { new_pin: String },
    ChangePin { old_pin: String, new_pin: String },
    ToggleAlwaysUv { pin: String },
}

#[derive(Debug)]
pub enum BackendEvent {
    OverviewFailed(String),
    OathListFailed(String),
    OverviewLoaded {
        status: DaemonStatus,
        dongle: Option<DongleOverview>,
        pin: Option<PinStatusInfo>,
        audit: Vec<AuditEntry>,
        warning: Option<String>,
    },
    OathListLoaded(Vec<OathItem>),
    OathCodeReady { name: String, code: String, step: u64 },
    PasskeysLoaded(PasskeyInventory),
    PqTestFinished { message: String, verified: bool },
    Spake2Armed { code: String, uri: String },
    Toast { is_error: bool, message: String },
    Busy(bool),
}

pub struct BackendHandle {
    tx: Sender<BackendCmd>,
    rx: Receiver<BackendEvent>,
}

impl BackendHandle {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<BackendCmd>();
        let (ev_tx, ev_rx) = mpsc::channel::<BackendEvent>();

        std::thread::Builder::new()
            .name("opensk-hub-worker".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio worker runtime");

                while let Ok(cmd) = cmd_rx.recv() {
                    let _ = ev_tx.send(BackendEvent::Busy(true));
                    ctx.request_repaint();
                    rt.block_on(handle_cmd(cmd, &ev_tx, &ctx));
                    let _ = ev_tx.send(BackendEvent::Busy(false));
                    ctx.request_repaint();
                }
            })
            .expect("spawn backend worker");

        Self {
            tx: cmd_tx,
            rx: ev_rx,
        }
    }

    pub fn send(&self, cmd: BackendCmd) {
        let _ = self.tx.send(cmd);
    }

    pub fn poll(&self) -> Vec<BackendEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

#[cfg(unix)]
async fn ipc_call(req: IpcRequest) -> Result<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let sock = default_socket_path();
    let mut stream = UnixStream::connect(&sock).await.map_err(|e| {
        anyhow!(
            "Could not connect to opensk-bled at {} ({e}). Is opensk-ble-bridge.service running?",
            sock.display()
        )
    })?;
    let bytes = serde_json::to_vec(&req)?;
    companion_core::ipc_types::check_frame_len(bytes.len())?;
    stream.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    companion_core::ipc_types::check_frame_len(len)?;
    let mut resp_buf = vec![0u8; len];
    stream.read_exact(&mut resp_buf).await?;
    let resp: IpcResponse = serde_json::from_slice(&resp_buf)?;
    match resp {
        IpcResponse::Ok { data } => Ok(data),
        IpcResponse::Denied { reason } => bail!("Denied: {reason}"),
        IpcResponse::Error { message } => bail!("{message}"),
    }
}

#[cfg(not(unix))]
async fn ipc_call(_req: IpcRequest) -> Result<serde_json::Value> {
    bail!("Local daemon IPC is currently Unix-socket (Linux); direct BLE engine arrives in M5.")
}

fn parse_dongle_overview(data: &serde_json::Value) -> Result<DongleOverview> {
    let info_hex = data["rpc_info_hex"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing rpc_info_hex"))?;
    let ctap_hex = data["ctap_get_info_hex"].as_str().unwrap_or("");
    let info = hex::decode(info_hex)?;
    let ctap = hex::decode(ctap_hex).unwrap_or_default();
    if info.len() < 16 {
        bail!("Dongle GetInfo too short ({} bytes)", info.len());
    }
    let ble_addr = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        info[9], info[8], info[7], info[6], info[5], info[4]
    );
    let mut did = [0u8; 4];
    did.copy_from_slice(&info[12..16]);
    Ok(DongleOverview {
        fw_major: info[0],
        fw_minor: info[1],
        paired_peers: info[3],
        did,
        pq_mldsa44: (info[10] & 0x01) != 0,
        spake2: (info[10] & 0x02) != 0,
        has_seed: (info[10] & 0x04) != 0,
        always_uv: (info[10] & 0x08) != 0,
        ble_addr,
        ctap_info_len: ctap.len(),
    })
}

fn send_ev(tx: &Sender<BackendEvent>, ctx: &egui::Context, ev: BackendEvent) {
    let _ = tx.send(ev);
    ctx.request_repaint();
}

async fn handle_cmd(cmd: BackendCmd, tx: &Sender<BackendEvent>, ctx: &egui::Context) {
    match cmd {
        BackendCmd::RefreshOverview => {
            let status = match ipc_call(IpcRequest::Status).await.and_then(|value| {
                Ok(serde_json::from_value::<DaemonStatus>(value)?)
            }) {
                Ok(status) => status,
                Err(e) => {
                    send_ev(tx, ctx, BackendEvent::OverviewFailed(format!("Status unavailable: {e:#}")));
                    return;
                }
            };
            let audit = ipc_call(IpcRequest::AuditLog { limit: 30 })
                .await
                .ok()
                .and_then(|v| serde_json::from_value::<Vec<AuditEntry>>(v["entries"].clone()).ok())
                .unwrap_or_default();

            let mut warning = None;
            let dongle = match ipc_call(IpcRequest::DongleInfo).await {
                Ok(v) => match parse_dongle_overview(&v) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        warning = Some(format!("Dongle info parse error: {e:#}"));
                        None
                    }
                },
                Err(e) => {
                    warning = Some(format!("Dongle unreachable: {e:#}"));
                    None
                }
            };
            let pin = if dongle.is_some() {
                ipc_call(IpcRequest::PinStatus)
                    .await
                    .ok()
                    .and_then(|v| serde_json::from_value::<PinStatusInfo>(v).ok())
            } else {
                None
            };
            send_ev(
                tx,
                ctx,
                BackendEvent::OverviewLoaded {
                    status,
                    dongle,
                    pin,
                    audit,
                    warning,
                },
            );
        }
        BackendCmd::RefreshOathList => match ipc_call(IpcRequest::OathList).await {
            Ok(v) => {
                match parse_accounts(&v) {
                    Ok(list) => send_ev(tx, ctx, BackendEvent::OathListLoaded(list)),
                    Err(e) => send_ev(tx, ctx, BackendEvent::OathListFailed(format!("{e:#}"))),
                }
            }
            Err(e) => send_ev(tx, ctx, BackendEvent::OathListFailed(format!("{e:#}"))),
        },
        BackendCmd::ComputeOathCode {
            name,
            digits,
            period,
        } => {
            let step = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() / period.max(1))
                .unwrap_or(0);
            match ipc_call(IpcRequest::OathCode {
                name: name.clone(),
                period,
            })
            .await
            {
                Ok(v) => {
                    match parse_code(&v, digits, step) {
                        Ok((code, step)) => send_ev(tx, ctx, BackendEvent::OathCodeReady { name, code, step }),
                        Err(e) => send_ev(tx, ctx, BackendEvent::Toast {
                            is_error: true,
                            message: e.to_string(),
                        }),
                    }
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("OATH code failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::AddOath {
            name,
            secret,
            digits,
            sha256,
        } => match ipc_call(IpcRequest::OathAdd {
            name: name.clone(),
            secret_hex: hex::encode(secret),
            digits,
            sha256,
        })
        .await
        {
            Ok(_) => {
                send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: false,
                        message: format!("Enrolled TOTP account '{name}' on nRF52840"),
                    },
                );
                Box::pin(handle_cmd(BackendCmd::RefreshOathList, tx, ctx)).await;
            }
            Err(e) => send_ev(
                tx,
                ctx,
                BackendEvent::Toast {
                    is_error: true,
                    message: format!("Add OATH failed: {e:#}"),
                },
            ),
        },
        BackendCmd::DeleteOath { name } => match ipc_call(IpcRequest::OathDelete {
            name: name.clone(),
        })
        .await
        {
            Ok(_) => {
                send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: false,
                        message: format!("Deleted OATH account '{name}'"),
                    },
                );
                Box::pin(handle_cmd(BackendCmd::RefreshOathList, tx, ctx)).await;
            }
            Err(e) => send_ev(
                tx,
                ctx,
                BackendEvent::Toast {
                    is_error: true,
                    message: format!("Delete OATH failed: {e:#}"),
                },
            ),
        },
        BackendCmd::ListPasskeys { pin } => match ipc_call(IpcRequest::PasskeyList { pin }).await {
            Ok(v) => match serde_json::from_value::<PasskeyInventory>(v) {
                Ok(inv) => send_ev(tx, ctx, BackendEvent::PasskeysLoaded(inv)),
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Invalid passkey response: {e}"),
                    },
                ),
            },
            Err(e) => send_ev(
                tx,
                ctx,
                BackendEvent::Toast {
                    is_error: true,
                    message: format!("List passkeys failed: {e:#}"),
                },
            ),
        },
        BackendCmd::DeletePasskey { pin, cred_id_hex } => {
            match ipc_call(IpcRequest::PasskeyDelete {
                pin: pin.clone(),
                cred_id_hex,
            })
            .await
            {
                Ok(_) => {
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: false,
                            message: "Passkey deleted from nRF52840".into(),
                        },
                    );
                    Box::pin(handle_cmd(BackendCmd::ListPasskeys { pin }, tx, ctx)).await;
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Delete passkey failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::RunPqSelfTest { rp_id } => {
            let mk = ipc_call(IpcRequest::PqMakeCredential {
                rp_id: rp_id.clone(),
            })
            .await;
            let Ok(mk_val) = mk else {
                send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("ML-DSA-44 MakeCredential failed: {:#}", mk.unwrap_err()),
                    },
                );
                return;
            };
            let cred_id_hex = mk_val["cred_id_hex"].as_str().unwrap_or("").to_string();
            let pk = hex::decode(mk_val["pk_hex"].as_str().unwrap_or("")).unwrap_or_default();
            let mut challenge = [0u8; 32];
            OsRng.fill_bytes(&mut challenge);
            let ga = ipc_call(IpcRequest::PqGetAssertion {
                rp_id: rp_id.clone(),
                cred_id_hex: cred_id_hex.clone(),
                client_data_hash_hex: hex::encode(challenge),
            })
            .await;
            match ga {
                Ok(ga_val) => {
                    let sig =
                        hex::decode(ga_val["sig_hex"].as_str().unwrap_or("")).unwrap_or_default();
                    let ok = mldsa44_verify_assertion(
                        &pk,
                        &sha256(rp_id.as_bytes()),
                        &challenge,
                        &sig,
                    );
                    let msg = format!(
                        "ML-DSA-44 (-48) {}: pk={}B sig={}B verify={}",
                        rp_id,
                        pk.len(),
                        sig.len(),
                        if ok { "PASS" } else { "FAIL" }
                    );
                    send_ev(tx, ctx, BackendEvent::PqTestFinished { message: msg.clone(), verified: ok });
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: !ok,
                            message: msg,
                        },
                    );
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("ML-DSA-44 GetAssertion failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::ArmSpake2Qr { did } => {
            let code = generate_spake2_code_80bit();
            let clean_code: String = code.chars().filter(|&c| c != '-').collect();
            match ipc_call(IpcRequest::ArmSpake2 {
                code: clean_code.clone(),
            })
            .await
            {
                Ok(_) => {
                    let uri = build_ble_pairing_uri(&did, &clean_code);
                    send_ev(tx, ctx, BackendEvent::Spake2Armed { code, uri });
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: false,
                            message: "Armed 80-bit single-use SPAKE2+ verifier (5 min TTL)".into(),
                        },
                    );
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Arm SPAKE2+ failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::UsbTofuPair => {
            let store = OsKeyringStore;
            let cfg = match default_pairing_path() {
                Ok(p) => p,
                Err(e) => {
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: true,
                            message: format!("Pairing path error: {e:#}"),
                        },
                    );
                    return;
                }
            };
            match usb_tofu_pair(&cfg, &store) {
                Ok(loaded) => {
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: false,
                            message: format!(
                                "USB TOFU paired {} (saved in {}). Restart opensk-bled to reload.",
                                loaded.meta.dongle_ble_addr, loaded.meta.secret_storage
                            ),
                        },
                    );
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("USB TOFU pairing failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::ExportBackupToPath { path } => {
            match ipc_call(IpcRequest::BackupExport).await {
                Ok(v) => {
                    let env_hex = v["envelope_hex"].as_str().unwrap_or("");
                    match hex::decode(env_hex) {
                        Ok(bytes) => {
                            let opts = WriteOptions::default()
                                .with_new_file_permissions(NewFilePermissions::Private);
                            match opts.atomic_write(&path, &bytes) {
                                Ok(_) => send_ev(
                                    tx,
                                    ctx,
                                    BackendEvent::Toast {
                                        is_error: false,
                                        message: format!(
                                            "Saved Tier-2 AEAD backup ({} bytes, mode 0600) to {}",
                                            bytes.len(),
                                            path.display()
                                        ),
                                    },
                                ),
                                Err(e) => send_ev(
                                    tx,
                                    ctx,
                                    BackendEvent::Toast {
                                        is_error: true,
                                        message: format!("Atomic write failed: {e}"),
                                    },
                                ),
                            }
                        }
                        Err(e) => send_ev(
                            tx,
                            ctx,
                            BackendEvent::Toast {
                                is_error: true,
                                message: format!("Invalid backup hex: {e}"),
                            },
                        ),
                    }
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Backup export failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::ImportBackupFromPath { path } => match std::fs::read(&path) {
            Ok(bytes) => match ipc_call(IpcRequest::BackupImport {
                envelope_hex: hex::encode(&bytes),
            })
            .await
            {
                Ok(_) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: false,
                        message: format!(
                            "Restored Tier-2 AEAD backup ({} bytes) onto nRF52840",
                            bytes.len()
                        ),
                    },
                ),
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Backup import failed: {e:#}"),
                    },
                ),
            },
            Err(e) => send_ev(
                tx,
                ctx,
                BackendEvent::Toast {
                    is_error: true,
                    message: format!("Failed to read {}: {e}", path.display()),
                },
            ),
        },
        BackendCmd::ProvisionBip39Seed { mnemonic } => {
            match bip39::Mnemonic::parse_normalized(&mnemonic) {
                Ok(m) => {
                    let seed64 = m.to_seed("");
                    let master = derive_master_seed_from_bip39(&seed64);
                    match ipc_call(IpcRequest::SetRecoverySeed {
                        master_seed_hex: hex::encode(master),
                    })
                    .await
                    {
                        Ok(_) => send_ev(
                            tx,
                            ctx,
                            BackendEvent::Toast {
                                is_error: false,
                                message: "Provisioned BIP39 recovery seed on nRF52840".into(),
                            },
                        ),
                        Err(e) => send_ev(
                            tx,
                            ctx,
                            BackendEvent::Toast {
                                is_error: true,
                                message: format!("Provision seed failed: {e:#}"),
                            },
                        ),
                    }
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Invalid BIP39 mnemonic: {e}"),
                    },
                ),
            }
        }
        BackendCmd::SetPin { new_pin } => match ipc_call(IpcRequest::PinSet { new_pin }).await {
            Ok(_) => {
                send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: false,
                        message: "FIDO2 PIN set on nRF52840".into(),
                    },
                );
                Box::pin(handle_cmd(BackendCmd::RefreshOverview, tx, ctx)).await;
            }
            Err(e) => send_ev(
                tx,
                ctx,
                BackendEvent::Toast {
                    is_error: true,
                    message: format!("Set PIN failed: {e:#}"),
                },
            ),
        },
        BackendCmd::ChangePin { old_pin, new_pin } => {
            match ipc_call(IpcRequest::PinChange { old_pin, new_pin }).await {
                Ok(_) => {
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: false,
                            message: "FIDO2 PIN changed on nRF52840".into(),
                        },
                    );
                    Box::pin(handle_cmd(BackendCmd::RefreshOverview, tx, ctx)).await;
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Change PIN failed: {e:#}"),
                    },
                ),
            }
        }
        BackendCmd::ToggleAlwaysUv { pin } => {
            match ipc_call(IpcRequest::ToggleAlwaysUv { pin }).await {
                Ok(v) => {
                    let on = v["always_uv"].as_bool().unwrap_or(false);
                    send_ev(
                        tx,
                        ctx,
                        BackendEvent::Toast {
                            is_error: false,
                            message: format!("alwaysUv is now {}", if on { "ENABLED" } else { "DISABLED" }),
                        },
                    );
                    Box::pin(handle_cmd(BackendCmd::RefreshOverview, tx, ctx)).await;
                }
                Err(e) => send_ev(
                    tx,
                    ctx,
                    BackendEvent::Toast {
                        is_error: true,
                        message: format!("Toggle alwaysUv failed: {e:#}"),
                    },
                ),
            }
        }
    }
}

fn parse_accounts(value: &serde_json::Value) -> Result<Vec<OathItem>> {
    let accounts = value["accounts"].as_array().ok_or_else(|| anyhow!("Invalid account list"))?;
    accounts.iter().map(|item| {
        let name = item["name"].as_str().unwrap_or_default();
        companion_core::otpauth::check_name(name)?;
        let digits = item["digits"].as_u64().unwrap_or_default();
        anyhow::ensure!((6..=8).contains(&digits), "Invalid number of digits");
        Ok(OathItem {
            name: name.to_owned(),
            alg: item["alg"].as_str().unwrap_or("Unknown").to_owned(),
            digits: digits as u8,
            code: None,
            computed_step: 0,
        })
    }).collect()
}

fn parse_code(value: &serde_json::Value, digits: u8, requested_step: u64) -> Result<(String, u64)> {
    anyhow::ensure!((6..=8).contains(&digits), "Invalid number of digits");
    // New daemons report the exact counter used after the user approves. Older
    // daemons get the earlier request time so we never extend a code's lifetime.
    let step = match value.get("step") {
        None => requested_step,
        Some(s) => s.as_u64().ok_or_else(|| anyhow!("Invalid time step"))?,
    };
    let code = if let Some(otp) = value["otp_u32"].as_u64() {
        format!("{otp:0width$}", width = digits as usize)
    } else {
        value["code"].as_str().unwrap_or_default().to_owned()
    };
    anyhow::ensure!(code.len() == digits as usize && code.bytes().all(|b| b.is_ascii_digit()),
        "Invalid code response");
    Ok((code, step))
}

#[test]
fn code_requires_valid_digits_and_tracks_actual_counter() {
    use serde_json::json;
    assert_eq!(parse_code(&json!({"otp_u32": 19, "step": 8}), 8, 7).unwrap(), ("00000019".into(), 8));
    assert_eq!(parse_code(&json!({"code":"012345"}), 6, 7).unwrap().1, 7);
    assert!(parse_code(&json!({"code":"------"}), 6, 7).is_err());
    assert!(parse_code(&json!({"otp_u32":1234567}), 6, 7).is_err());
    assert!(parse_accounts(&json!({"accounts":[{"name":"key","digits":262}]})).is_err());
    assert!(parse_accounts(&json!({})).is_err());
}
