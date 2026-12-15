//! Local Unix-socket IPC server with `SO_PEERCRED` peer inspection, privilege-tiered authz,
//! and append-only audit logging (`audit.jsonl`).

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use companion_core::approval::{ApprovalHandler, ApprovalPrompt, parse_ctap2_summary};
use companion_core::ipc_types::{
    AuditEntry, DaemonStatus, IpcRequest, IpcResponse, PrivilegeTier,
};
use companion_core::transport::HubEngine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, oneshot};

pub struct DaemonContext {
    pub engine: Arc<HubEngine>,
    pub approval: Arc<dyn ApprovalHandler>,
    pub uhid_active: bool,
    pub audit_path: PathBuf,
    audit_lock: Mutex<()>,
}

impl DaemonContext {
    pub fn new(
        engine: Arc<HubEngine>,
        approval: Arc<dyn ApprovalHandler>,
        uhid_active: bool,
        audit_path: PathBuf,
    ) -> Self {
        Self {
            engine,
            approval,
            uhid_active,
            audit_path,
            audit_lock: Mutex::new(()),
        }
    }

    pub async fn record_audit(&self, entry: &AuditEntry) {
        let _guard = self.audit_lock.lock().await;
        if let Some(parent) = self.audit_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(line) = serde_json::to_string(entry)
            && let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.audit_path)
        {
            let _ = writeln!(f, "{line}");
        }
    }

    pub async fn read_audit_tail(&self, limit: usize) -> Vec<AuditEntry> {
        let _guard = self.audit_lock.lock().await;
        let Ok(text) = std::fs::read_to_string(&self.audit_path) else {
            return Vec::new();
        };
        let mut entries: Vec<AuditEntry> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
            .collect();
        let take = limit.min(200);
        if entries.len() > take {
            entries.drain(0..entries.len() - take);
        }
        entries
    }
}

pub fn default_audit_path() -> PathBuf {
    if let Ok(state) = std::env::var("XDG_STATE_HOME")
        && !state.is_empty()
    {
        return PathBuf::from(state).join("opensk-ble/audit.jsonl");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/state/opensk-ble/audit.jsonl");
    }
    PathBuf::from("/tmp/opensk-ble-audit.jsonl")
}

pub async fn run_ipc_server(socket_path: &Path, ctx: Arc<DaemonContext>) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("Failed to bind IPC socket at {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    println!("[IPC] Listening on {} (0600, SO_PEERCRED)", socket_path.display());

    loop {
        let (stream, _) = listener.accept().await?;
        let ctx_clone = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, ctx_clone).await {
                eprintln!("[IPC] Client error: {e:#}");
            }
        });
    }
}

fn resolve_peer_exe(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!("pid:{pid}"))
}

async fn handle_client(mut stream: UnixStream, ctx: Arc<DaemonContext>) -> Result<()> {
    let cred = stream.peer_cred().context("SO_PEERCRED failed")?;
    let my_uid = unsafe { libc::geteuid() };
    if cred.uid() != my_uid {
        let resp = IpcResponse::Denied {
            reason: format!("UID {} not authorized (expected {})", cred.uid(), my_uid),
        };
        write_ipc_frame(&mut stream, &resp).await?;
        return Ok(());
    }
    let peer_pid = cred.pid().unwrap_or(0) as u32;
    let peer_exe = resolve_peer_exe(peer_pid);

    let req: IpcRequest = read_ipc_frame(&mut stream).await?;
    let resp = dispatch_ipc(req, peer_pid, &peer_exe, &ctx).await;
    write_ipc_frame(&mut stream, &resp).await?;
    Ok(())
}

pub async fn dispatch_ipc(
    req: IpcRequest,
    peer_pid: u32,
    peer_exe: &str,
    ctx: &DaemonContext,
) -> IpcResponse {
    let tier = req.tier();
    let label = req.summary_label();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Enforce Tier 1 approval gate OUTSIDE the BLE lock.
    if tier == PrivilegeTier::Tier1Privileged {
        let (site, account, op_desc) = match &req {
            IpcRequest::Ctap2Cbor { cbor_hex } => {
                let bytes = hex::decode(cbor_hex).unwrap_or_default();
                let s = parse_ctap2_summary(&bytes);
                (s.rp_id, s.user_name, s.op_name.to_string())
            }
            IpcRequest::PqMakeCredential { rp_id } | IpcRequest::PqGetAssertion { rp_id, .. } => {
                (Some(rp_id.clone()), None, label.clone())
            }
            _ => (None, None, label.clone()),
        };

        let prompt = ApprovalPrompt {
            title: "OpenSK-BLE Privileged Request".into(),
            operation: op_desc.clone(),
            site: site.clone(),
            account,
            caller: format!("{peer_exe} (pid {peer_pid})"),
        };
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let approved = ctx.approval.approve(prompt, cancel_rx).await;

        ctx.record_audit(&AuditEntry {
            timestamp_unix: now,
            peer_pid,
            peer_exe: peer_exe.to_string(),
            op: op_desc,
            tier,
            approved,
            detail: site.unwrap_or_default(),
        })
        .await;

        if !approved {
            return IpcResponse::Denied {
                reason: format!("User denied privileged IPC request: {label}"),
            };
        }
    }

    match execute_ipc_req(req, ctx).await {
        Ok(data) => IpcResponse::Ok { data },
        Err(e) => IpcResponse::Error {
            message: format!("{e:#}"),
        },
    }
}

async fn execute_ipc_req(req: IpcRequest, ctx: &DaemonContext) -> Result<serde_json::Value> {
    match req {
        IpcRequest::Status => {
            let meta = ctx.engine.pairing_meta();
            let status = DaemonStatus {
                ble_connected: ctx.engine.is_connected().await,
                dongle_ble_addr: meta.dongle_ble_addr.clone(),
                dongle_did_hex: meta.dongle_did_hex.clone(),
                idle_release_secs: ctx.engine.idle_release_secs(),
                secret_storage: meta.secret_storage.clone(),
                uhid_active: ctx.uhid_active,
            };
            Ok(serde_json::to_value(status)?)
        }
        IpcRequest::DongleInfo => {
            let info = ctx.engine.get_info().await?;
            let ctap = ctx.engine.ctap2_cbor(&[0x04]).await?;
            Ok(serde_json::json!({
                "rpc_info_hex": hex::encode(info),
                "ctap_get_info_hex": hex::encode(ctap),
            }))
        }
        IpcRequest::PinStatus => {
            let eng = Arc::clone(&ctx.engine);
            let status = companion_core::ctap2::get_pin_status(move |cmd| {
                let eng = Arc::clone(&eng);
                async move { eng.ctap2_cbor(&cmd).await }
            })
            .await?;
            Ok(serde_json::to_value(status)?)
        }
        IpcRequest::OathList => {
            let (st, data) = ctx.engine.oath_op(&[0x02]).await?;
            if st != 0 {
                bail!("OATH list failed: 0x{:02x}", st);
            }
            let mut accounts = Vec::new();
            let mut pos = 0;
            while pos < data.len() {
                let nlen = data[pos] as usize;
                pos += 1;
                if pos + nlen + 2 > data.len() {
                    break;
                }
                let name = String::from_utf8_lossy(&data[pos..pos + nlen]).to_string();
                pos += nlen;
                let alg = if data[pos] == 0 { "SHA1" } else { "SHA256" };
                let digits = data[pos + 1];
                pos += 2;
                accounts.push(serde_json::json!({ "name": name, "alg": alg, "digits": digits }));
            }
            Ok(serde_json::json!({ "accounts": accounts }))
        }
        IpcRequest::PqAlgs => {
            let algs = ctx.engine.pq_get_algs().await?;
            Ok(serde_json::json!({ "algs": algs }))
        }
        IpcRequest::AuditLog { limit } => {
            let entries = ctx.read_audit_tail(limit).await;
            Ok(serde_json::json!({ "entries": entries }))
        }
        IpcRequest::Ctap2Cbor { cbor_hex } => {
            let cmd = hex::decode(cbor_hex)?;
            let resp = ctx.engine.ctap2_cbor(&cmd).await?;
            Ok(serde_json::json!({ "resp_hex": hex::encode(resp) }))
        }
        IpcRequest::PinSet { new_pin } => {
            let eng = Arc::clone(&ctx.engine);
            companion_core::ctap2::set_pin(
                move |cmd| {
                    let eng = Arc::clone(&eng);
                    async move { eng.ctap2_cbor(&cmd).await }
                },
                &new_pin,
            )
            .await?;
            Ok(serde_json::json!({ "pin_set": true }))
        }
        IpcRequest::PinChange { old_pin, new_pin } => {
            let eng = Arc::clone(&ctx.engine);
            companion_core::ctap2::change_pin(
                move |cmd| {
                    let eng = Arc::clone(&eng);
                    async move { eng.ctap2_cbor(&cmd).await }
                },
                &old_pin,
                &new_pin,
            )
            .await?;
            Ok(serde_json::json!({ "pin_changed": true }))
        }
        IpcRequest::ToggleAlwaysUv { pin } => {
            let eng = Arc::clone(&ctx.engine);
            let always_uv = companion_core::ctap2::toggle_always_uv(
                move |cmd| {
                    let eng = Arc::clone(&eng);
                    async move { eng.ctap2_cbor(&cmd).await }
                },
                &pin,
            )
            .await?;
            Ok(serde_json::json!({ "always_uv": always_uv }))
        }
        IpcRequest::PasskeyList { pin } => {
            let eng = Arc::clone(&ctx.engine);
            let inv = companion_core::ctap2::list_discoverable_passkeys(
                move |cmd| {
                    let eng = Arc::clone(&eng);
                    async move { eng.ctap2_cbor(&cmd).await }
                },
                &pin,
            )
            .await?;
            Ok(serde_json::to_value(inv)?)
        }
        IpcRequest::PasskeyDelete { pin, cred_id_hex } => {
            let cred_id = hex::decode(&cred_id_hex)?;
            let eng = Arc::clone(&ctx.engine);
            companion_core::ctap2::delete_discoverable_passkey(
                move |cmd| {
                    let eng = Arc::clone(&eng);
                    async move { eng.ctap2_cbor(&cmd).await }
                },
                &pin,
                &cred_id,
            )
            .await?;
            Ok(serde_json::json!({ "deleted": cred_id_hex }))
        }
        IpcRequest::OathAdd {
            name,
            secret_hex,
            digits,
            sha256,
        } => {
            let secret = hex::decode(&secret_hex)?;
            companion_core::otpauth::check_enrollment(&name, &secret, digits)?;
            let mut payload = Vec::new();
            payload.push(0x01);
            payload.push(u8::from(sha256));
            payload.push(digits);
            payload.push(name.len() as u8);
            payload.extend_from_slice(name.as_bytes());
            payload.extend_from_slice(&secret);
            let (st, _) = ctx.engine.oath_op(&payload).await?;
            if st != 0 {
                bail!("OATH add failed: 0x{:02x}", st);
            }
            Ok(serde_json::json!({ "added": name }))
        }
        IpcRequest::OathDelete { name } => {
            companion_core::otpauth::check_name(&name)?;
            let mut payload = vec![0x03, name.len() as u8];
            payload.extend_from_slice(name.as_bytes());
            let (st, _) = ctx.engine.oath_op(&payload).await?;
            if st != 0 {
                bail!("OATH delete failed: 0x{:02x}", st);
            }
            Ok(serde_json::json!({ "deleted": name }))
        }
        IpcRequest::OathCode { name, period } => {
            companion_core::otpauth::check_name(&name)?;
            anyhow::ensure!(period > 0, "OTP period must be positive");
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let counter = now / period.max(1);
            let mut payload = vec![0x04];
            payload.extend_from_slice(&counter.to_be_bytes());
            payload.push(name.len() as u8);
            payload.extend_from_slice(name.as_bytes());
            let (st, data) = ctx.engine.oath_op(&payload).await?;
            if st != 0 || data.len() != 4 {
                bail!("OATH code failed: 0x{:02x}", st);
            }
            let otp = u32::from_be_bytes(data[0..4].try_into().unwrap());
            Ok(serde_json::json!({ "name": name, "code": format!("{otp:06}"), "otp_u32": otp, "step": counter }))
        }
        IpcRequest::BackupExport => {
            let env = ctx.engine.backup_export().await?;
            Ok(serde_json::json!({ "envelope_hex": hex::encode(env) }))
        }
        IpcRequest::BackupImport { envelope_hex } => {
            let env = hex::decode(envelope_hex)?;
            ctx.engine.backup_import(&env).await?;
            Ok(serde_json::json!({ "imported": true }))
        }
        IpcRequest::SetRecoverySeed { master_seed_hex } => {
            let bytes = hex::decode(master_seed_hex)?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("master_seed must be 32 bytes"))?;
            ctx.engine.set_recovery_seed(&seed).await?;
            Ok(serde_json::json!({ "provisioned": true }))
        }
        IpcRequest::ArmSpake2 { code } => {
            ctx.engine.arm_spake2(&code).await?;
            Ok(serde_json::json!({ "armed": true }))
        }
        IpcRequest::PqMakeCredential { rp_id } => {
            let (cred_id, pk) = ctx.engine.pq_make_credential(&rp_id).await?;
            Ok(serde_json::json!({
                "cred_id_hex": hex::encode(cred_id),
                "pk_hex": hex::encode(pk),
            }))
        }
        IpcRequest::PqGetAssertion {
            rp_id,
            cred_id_hex,
            client_data_hash_hex,
        } => {
            let cred_id: [u8; 48] = hex::decode(cred_id_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("cred_id must be 48 bytes"))?;
            let cdh: [u8; 32] = hex::decode(client_data_hash_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("client_data_hash must be 32 bytes"))?;
            let sig = ctx.engine.pq_get_assertion(&rp_id, &cred_id, &cdh).await?;
            Ok(serde_json::json!({ "sig_hex": hex::encode(sig) }))
        }
    }
}

pub async fn read_ipc_frame<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    companion_core::ipc_types::check_frame_len(len)?;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

pub async fn write_ipc_frame<T: serde::Serialize>(
    stream: &mut UnixStream,
    msg: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    companion_core::ipc_types::check_frame_len(bytes.len())?;
    stream.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}
