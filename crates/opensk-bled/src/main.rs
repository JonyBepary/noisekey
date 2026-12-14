mod ipc;
mod uhid;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use companion_core::approval::DesktopApprovalHandler;
use companion_core::ipc_types::default_socket_path;
use companion_core::keystore::{OsKeyringStore, default_pairing_path, load_or_migrate_pairing};
use companion_core::transport::HubEngine;

use crate::ipc::{DaemonContext, default_audit_path, run_ipc_server};

#[derive(Parser)]
#[command(
    name = "opensk-bled",
    about = "OpenSK-BLE local daemon: /dev/uhid FIDO2 bridge + Unix-socket IPC + BLE idle-release"
)]
struct Args {
    #[arg(long, help = "Path to pairing metadata JSON")]
    config: Option<PathBuf>,

    #[arg(long, help = "Unix socket path (default: $XDG_RUNTIME_DIR/opensk-ble.sock)")]
    socket: Option<PathBuf>,

    #[arg(long, default_value_t = 180, help = "BLE GATT chunk size (20..240)")]
    chunk_size: usize,

    #[arg(
        long,
        default_value_t = 20,
        help = "Release BLE connection after N idle seconds (0 = keep open)"
    )]
    idle_release_secs: u64,

    #[arg(long, default_value_t = false, help = "Disable /dev/uhid (IPC-only mode)")]
    no_uhid: bool,

    #[arg(long, default_value_t = false, help = "Auto-approve prompts (testing only)")]
    auto_approve: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let cfg_path = match args.config {
        Some(p) => p,
        None => default_pairing_path()?,
    };
    let sock_path = args.socket.unwrap_or_else(default_socket_path);

    let store = OsKeyringStore;
    let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
    println!(
        "[opensk-bled] Loaded pairing for {} (secret store: {})",
        pairing.meta.dongle_ble_addr, pairing.meta.secret_storage
    );

    let engine = Arc::new(HubEngine::new(
        pairing,
        args.chunk_size,
        Duration::from_secs(args.idle_release_secs),
    ));
    let _watchdog = engine.spawn_idle_watchdog();

    let approval = Arc::new(DesktopApprovalHandler {
        auto_approve: args.auto_approve,
    });
    let ctx = Arc::new(DaemonContext::new(
        Arc::clone(&engine),
        approval,
        !args.no_uhid,
        default_audit_path(),
    ));

    if args.no_uhid {
        run_ipc_server(&sock_path, ctx).await
    } else {
        let ipc_ctx = Arc::clone(&ctx);
        let uhid_ctx = Arc::clone(&ctx);
        let ipc_fut = run_ipc_server(&sock_path, ipc_ctx);
        let uhid_fut = uhid::run_uhid_loop(uhid_ctx);
        tokio::try_join!(ipc_fut, uhid_fut)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ipc::{DaemonContext, dispatch_ipc, read_ipc_frame, run_ipc_server, write_ipc_frame};
    use super::uhid::TransactionTracker;
    use companion_core::approval::StaticApprovalHandler;
    use companion_core::ipc_types::{IpcRequest, IpcResponse};
    use companion_core::keystore::{
        DEFAULT_SECRET_ID, MemorySecretStore, PairingMetadata, save_pairing,
    };
    use companion_core::transport::HubEngine;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UnixStream;

    fn make_test_ctx(tag: &str, allow_approvals: bool) -> (Arc<DaemonContext>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "opensk-bled-test-{}-{tag}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        let store = MemorySecretStore::default();
        let meta = PairingMetadata {
            host_static_pub_hex: "11".repeat(32),
            dongle_static_pub_hex: "22".repeat(32),
            dongle_ble_addr: "AA:BB:CC:DD:EE:FF".into(),
            dongle_did_hex: Some("aabbccdd".into()),
            secret_key_id: DEFAULT_SECRET_ID.into(),
            secret_storage: "memory".into(),
        };
        let pairing = save_pairing(&dir.join("pairing.json"), &store, meta, &[0x42; 32]).unwrap();
        let engine = Arc::new(HubEngine::new(pairing, 180, Duration::from_secs(20)));
        let ctx = Arc::new(DaemonContext::new(
            engine,
            Arc::new(StaticApprovalHandler {
                allow: allow_approvals,
            }),
            false,
            dir.join("audit.jsonl"),
        ));
        (ctx, dir)
    }

    #[tokio::test]
    async fn tier1_ipc_denied_when_approval_rejected_and_logged_in_audit() {
        let (ctx, dir) = make_test_ctx("tier1", false);
        // Tier 0 succeeds without approval
        let r0 = dispatch_ipc(IpcRequest::Status, 1234, "/usr/bin/test", &ctx).await;
        assert!(matches!(r0, IpcResponse::Ok { .. }));

        // Tier 1 BackupExport is DENIED when approval returns false
        let r1 = dispatch_ipc(IpcRequest::BackupExport, 1234, "/usr/bin/malware", &ctx).await;
        assert!(matches!(r1, IpcResponse::Denied { .. }));

        // Audit log records the denied attempt
        let log = ctx.read_audit_tail(10).await;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].peer_exe, "/usr/bin/malware");
        assert!(!log[0].approved);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_socket_ipc_roundtrip_serves_status() {
        let (ctx, dir) = make_test_ctx("sock", false);
        let sock = dir.join("test.sock");
        let sock_srv = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = run_ipc_server(&sock_srv, ctx).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut stream = UnixStream::connect(&sock).await.unwrap();
        write_ipc_frame(&mut stream, &IpcRequest::Status)
            .await
            .unwrap();
        let resp: IpcResponse = read_ipc_frame(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::Ok { .. }));

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ctaphid_tracker_enforces_busy_and_cancel() {
        let mut tracker = TransactionTracker::default();
        let cid1 = [0, 0, 0, 1];
        let cid2 = [0, 0, 0, 2];

        let mut rx = tracker.try_begin(cid1).unwrap();
        // Second overlapping transaction must be rejected with BUSY
        assert!(tracker.try_begin(cid2).is_err());
        // Cancel on wrong CID does nothing
        assert!(!tracker.cancel(cid2));
        // Cancel on active CID triggers oneshot immediately
        assert!(tracker.cancel(cid1));
        assert!(rx.try_recv().is_ok());

        tracker.finish(cid1);
        assert!(tracker.try_begin(cid2).is_ok());
    }
}
