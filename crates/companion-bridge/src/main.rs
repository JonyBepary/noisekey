//! Thin OpenSK-BLE CLI: talks to running `opensk-bled` over Unix-socket IPC when available,
//! falling back to direct `companion-core` BLE when the daemon is stopped.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use bip39::{Language, Mnemonic};
use clap::{Parser, Subcommand};
use companion_core::ipc_types::{IpcRequest, IpcResponse, default_socket_path};
use companion_core::keystore::{OsKeyringStore, default_pairing_path, load_or_migrate_pairing};
use companion_core::transport::{BleCompanionClient, ble_spake2_pair};
use companion_core::usb::{usb_arm_spake2, usb_set_recovery_seed, usb_tofu_pair};
use companion_proto::pq::{derive_master_seed_from_bip39, mldsa44_verify_assertion};
use companion_proto::sha256;
use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(
    name = "opensk-ble",
    about = "OpenSK BLE Noise_XXhfs Companion CLI (multiplexes via opensk-bled IPC)"
)]
struct Cli {
    #[arg(long, help = "Path to pairing metadata JSON")]
    config: Option<PathBuf>,

    #[arg(long, help = "Path to opensk-bled Unix socket")]
    socket: Option<PathBuf>,

    #[arg(long, default_value_t = false, help = "Bypass opensk-bled IPC and connect directly over BLE")]
    direct: bool,

    #[arg(long, default_value_t = 180, help = "BLE GATT chunk size (20..240)")]
    chunk_size: usize,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Query live opensk-bled daemon status over Unix socket IPC
    Status,
    /// View recent privileged audit log entries from opensk-bled
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// One-time USB TOFU pairing with the nice!nano over USB CTAPHID (stores secret in OS Keyring)
    Pair,
    /// Arm a single-use RFC 9383 SPAKE2+ code on the dongle (over USB, IPC, or BLE)
    ArmBlePair {
        code: String,
        #[arg(long, default_value_t = false)]
        usb: bool,
    },
    /// Pair purely over BLE using a one-time SPAKE2+ code (no USB cable needed)
    PairBle { code: String },
    /// Fetch Dongle v1.2 + CTAP2 GetInfo (via opensk-bled IPC if running, else direct BLE)
    Info,
    /// Launch the opensk-bled daemon directly in foreground (convenience alias)
    Bridge {
        #[arg(long, default_value_t = false)]
        auto_approve: bool,
    },
    /// Manage OATH TOTP/HOTP accounts
    Oath {
        #[command(subcommand)]
        action: OathCmd,
    },
    /// BIP39 24-word recovery seed + Tier-2 AEAD encrypted state backup
    Backup {
        #[command(subcommand)]
        action: BackupCmd,
    },
    /// Post-Quantum Passkeys (RFC 9964 / FIPS 204 ML-DSA-44, COSE -48)
    Pq {
        #[command(subcommand)]
        action: PqCmd,
    },
}

#[derive(Subcommand)]
enum OathCmd {
    Add {
        name: String,
        secret_hex: String,
        #[arg(long, default_value_t = 6)]
        digits: u8,
        #[arg(long, default_value_t = false)]
        sha256: bool,
    },
    List,
    Delete { name: String },
    Code {
        name: String,
        #[arg(long, default_value_t = 30)]
        period: u64,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    SeedNew {
        #[arg(long, default_value_t = false)]
        usb: bool,
        #[arg(long, default_value = "")]
        passphrase: String,
    },
    SeedRestore {
        mnemonic: String,
        #[arg(long, default_value_t = false)]
        usb: bool,
        #[arg(long, default_value = "")]
        passphrase: String,
    },
    Export { file: PathBuf },
    Import { file: PathBuf },
}

#[derive(Subcommand)]
enum PqCmd {
    Algs,
    Test {
        #[arg(long, default_value = "webauthn.io")]
        rp: String,
    },
}

async fn try_ipc(sock_path: &Path, req: &IpcRequest) -> Result<Option<serde_json::Value>> {
    if !sock_path.exists() {
        return Ok(None);
    }
    let Ok(mut stream) = UnixStream::connect(sock_path).await else {
        return Ok(None);
    };
    let bytes = serde_json::to_vec(req)?;
    companion_core::ipc_types::check_frame_len(bytes.len())?;
    stream.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    companion_core::ipc_types::check_frame_len(len)?;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let resp: IpcResponse = serde_json::from_slice(&buf)?;
    match resp {
        IpcResponse::Ok { data } => Ok(Some(data)),
        IpcResponse::Denied { reason } => bail!("Denied by opensk-bled: {reason}"),
        IpcResponse::Error { message } => bail!("opensk-bled error: {message}"),
    }
}

fn print_dongle_info(info: &[u8], ctap_info: &[u8]) {
    println!("Dongle RPC GetInfo ({} bytes): {}", info.len(), hex::encode(info));
    if info.len() >= 12 {
        let caps = info[10];
        let did = if info.len() >= 16 {
            hex::encode(&info[12..16])
        } else {
            "-".into()
        };
        println!(
            "  Firmware v{}.{} | Paired Peers: {} | DID: {} | ML-DSA-44: {} | SPAKE2+: {} | BIP39 Seed: {} | alwaysUv: {}",
            info[0],
            info[1],
            info[3],
            did,
            (caps & 1) != 0,
            (caps & 2) != 0,
            (caps & 4) != 0,
            (caps & 8) != 0,
        );
    }
    println!(
        "CTAP2 AuthenticatorGetInfo ({} bytes, status=0x{:02x}): {}",
        ctap_info.len(),
        ctap_info.first().copied().unwrap_or(0xFF),
        hex::encode(ctap_info)
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg_path = match cli.config {
        Some(p) => p,
        None => default_pairing_path()?,
    };
    let sock_path = cli.socket.unwrap_or_else(default_socket_path);
    let store = OsKeyringStore;

    match cli.cmd {
        Cmd::Status => {
            let Some(data) = try_ipc(&sock_path, &IpcRequest::Status).await? else {
                bail!("opensk-bled is not running (socket {} not found)", sock_path.display());
            };
            println!("{}", serde_json::to_string_pretty(&data)?);
        }
        Cmd::Audit { limit } => {
            let Some(data) = try_ipc(&sock_path, &IpcRequest::AuditLog { limit }).await? else {
                bail!("opensk-bled is not running");
            };
            println!("{}", serde_json::to_string_pretty(&data)?);
        }
        Cmd::Pair => {
            let loaded = usb_tofu_pair(&cfg_path, &store)?;
            println!("USB TOFU pairing succeeded!");
            println!("  Metadata:      {}", cfg_path.display());
            println!("  Secret Store:  {}", loaded.meta.secret_storage);
            println!("  Dongle BLE:    {}", loaded.meta.dongle_ble_addr);
            println!(
                "  Dongle DID:    {}",
                loaded.meta.dongle_did_hex.as_deref().unwrap_or("-")
            );
            println!("  Dongle X25519: {}", loaded.meta.dongle_static_pub_hex);
            println!("  Host X25519:   {}", loaded.meta.host_static_pub_hex);
        }
        Cmd::ArmBlePair { code, usb } => {
            if code.trim().len() < 6 {
                bail!("One-time SPAKE2+ pairing code must be at least 6 characters");
            }
            if usb {
                usb_arm_spake2(code.trim())?;
                println!("Armed single-use SPAKE2+ verifier over USB (5 attempts, 5-min TTL).");
            } else if !cli.direct
                && try_ipc(
                    &sock_path,
                    &IpcRequest::ArmSpake2 {
                        code: code.trim().into(),
                    },
                )
                .await?
                .is_some()
            {
                println!("Armed single-use SPAKE2+ verifier via opensk-bled IPC (5 attempts, 5-min TTL).");
            } else {
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                client.arm_spake2(code.trim()).await?;
                client.disconnect().await?;
                println!("Armed single-use SPAKE2+ verifier over direct BLE (5 attempts, 5-min TTL).");
            }
        }
        Cmd::PairBle { code } => {
            let loaded = ble_spake2_pair(code.trim(), &cfg_path, &store, cli.chunk_size).await?;
            println!("Wireless BLE SPAKE2+ pairing succeeded!");
            println!("  Metadata:      {}", cfg_path.display());
            println!("  Secret Store:  {}", loaded.meta.secret_storage);
            println!("  Dongle BLE:    {}", loaded.meta.dongle_ble_addr);
            println!(
                "  Dongle DID:    {}",
                loaded.meta.dongle_did_hex.as_deref().unwrap_or("-")
            );
        }
        Cmd::Info => {
            if !cli.direct
                && let Some(data) = try_ipc(&sock_path, &IpcRequest::DongleInfo).await?
            {
                println!("Connected via opensk-bled IPC (multiplexed Noise_XXhfs BLE)!");
                let info = hex::decode(data["rpc_info_hex"].as_str().unwrap_or(""))?;
                let ctap = hex::decode(data["ctap_get_info_hex"].as_str().unwrap_or(""))?;
                print_dongle_info(&info, &ctap);
                return Ok(());
            }
            let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
            let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
            println!("Noise_XXhfs (X25519 + ML-KEM-768) direct BLE session authenticated!");
            let info = client.get_info().await?;
            let ctap = client.ctap2_cbor(&[0x04]).await?;
            print_dongle_info(&info, &ctap);
            client.disconnect().await?;
        }
        Cmd::Bridge { auto_approve } => {
            let exe = std::env::current_exe()?
                .with_file_name("opensk-bled");
            let mut cmd = std::process::Command::new(&exe);
            cmd.arg("--config").arg(&cfg_path);
            cmd.arg("--socket").arg(&sock_path);
            cmd.arg("--chunk-size").arg(cli.chunk_size.to_string());
            if auto_approve {
                cmd.arg("--auto-approve");
            }
            let st = cmd.status()?;
            if !st.success() {
                bail!("opensk-bled exited with {st}");
            }
        }
        Cmd::Oath { action } => match action {
            OathCmd::Add {
                name,
                secret_hex,
                digits,
                sha256,
            } => {
                let secret = hex::decode(&secret_hex)?;
                companion_core::otpauth::check_enrollment(&name, &secret, digits)?;
                if !cli.direct
                    && try_ipc(
                        &sock_path,
                        &IpcRequest::OathAdd {
                            name: name.clone(),
                            secret_hex: secret_hex.clone(),
                            digits,
                            sha256,
                        },
                    )
                    .await?
                    .is_some()
                {
                    println!("Added OATH account '{name}' via opensk-bled");
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let mut req = vec![0x01, u8::from(sha256), digits, name.len() as u8];
                req.extend_from_slice(name.as_bytes());
                req.extend_from_slice(&secret);
                let (st, _) = client.oath_op(&req).await?;
                if st != 0 {
                    bail!("OATH add failed: 0x{:02x}", st);
                }
                println!("Added OATH account '{name}'");
                client.disconnect().await?;
            }
            OathCmd::List => {
                if !cli.direct
                    && let Some(data) = try_ipc(&sock_path, &IpcRequest::OathList).await?
                {
                    if let Some(arr) = data["accounts"].as_array() {
                        for item in arr {
                            println!(
                                "  - {} ({}, {} digits)",
                                item["name"].as_str().unwrap_or(""),
                                item["alg"].as_str().unwrap_or(""),
                                item["digits"].as_u64().unwrap_or(6),
                            );
                        }
                    }
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let (st, data) = client.oath_op(&[0x02]).await?;
                if st != 0 {
                    bail!("OATH list failed: 0x{:02x}", st);
                }
                let mut pos = 0;
                while pos < data.len() {
                    let nlen = data[pos] as usize;
                    pos += 1;
                    let name = String::from_utf8_lossy(&data[pos..pos + nlen]);
                    pos += nlen;
                    let alg = if data[pos] == 0 { "SHA1" } else { "SHA256" };
                    let digits = data[pos + 1];
                    pos += 2;
                    println!("  - {name} ({alg}, {digits} digits)");
                }
                client.disconnect().await?;
            }
            OathCmd::Delete { name } => {
                companion_core::otpauth::check_name(&name)?;
                if !cli.direct
                    && try_ipc(&sock_path, &IpcRequest::OathDelete { name: name.clone() })
                        .await?
                        .is_some()
                {
                    println!("Deleted OATH account '{name}' via opensk-bled");
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let mut req = vec![0x03, name.len() as u8];
                req.extend_from_slice(name.as_bytes());
                let (st, _) = client.oath_op(&req).await?;
                if st != 0 {
                    bail!("OATH delete failed: 0x{:02x}", st);
                }
                println!("Deleted OATH account '{name}'");
                client.disconnect().await?;
            }
            OathCmd::Code { name, period } => {
                companion_core::otpauth::check_name(&name)?;
                anyhow::ensure!(period > 0, "OTP period must be positive");
                if !cli.direct
                    && let Some(data) = try_ipc(
                        &sock_path,
                        &IpcRequest::OathCode {
                            name: name.clone(),
                            period,
                        },
                    )
                    .await?
                {
                    println!("{name}: {}", data["code"].as_str().unwrap_or(""));
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let counter = now / period.max(1);
                let mut req = vec![0x04];
                req.extend_from_slice(&counter.to_be_bytes());
                req.push(name.len() as u8);
                req.extend_from_slice(name.as_bytes());
                let (st, data) = client.oath_op(&req).await?;
                if st != 0 || data.len() != 4 {
                    bail!("OATH compute failed: 0x{:02x}", st);
                }
                let otp = u32::from_be_bytes(data[0..4].try_into().unwrap());
                println!("{name}: {otp:06}");
                client.disconnect().await?;
            }
        },
        Cmd::Backup { action } => match action {
            BackupCmd::SeedNew { usb, passphrase } => {
                let mut entropy = [0u8; 32];
                OsRng.fill_bytes(&mut entropy);
                let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
                    .map_err(|e| anyhow!("BIP39 generation failed: {e}"))?;
                let master_seed = derive_master_seed_from_bip39(&mnemonic.to_seed(&passphrase));
                if usb {
                    usb_set_recovery_seed(&master_seed)?;
                } else if !cli.direct
                    && try_ipc(
                        &sock_path,
                        &IpcRequest::SetRecoverySeed {
                            master_seed_hex: hex::encode(master_seed),
                        },
                    )
                    .await?
                    .is_some()
                {
                } else {
                    let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                    let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                    client.set_recovery_seed(&master_seed).await?;
                    client.disconnect().await?;
                }
                println!("=== WRITE DOWN YOUR 24-WORD RECOVERY SEED (SHOWN ONCE) ===");
                println!("{mnemonic}");
                println!("==========================================================");
            }
            BackupCmd::SeedRestore {
                mnemonic,
                usb,
                passphrase,
            } => {
                let parsed = Mnemonic::parse_in_normalized(Language::English, &mnemonic)
                    .map_err(|e| anyhow!("Invalid BIP39 mnemonic: {e}"))?;
                let master_seed = derive_master_seed_from_bip39(&parsed.to_seed(&passphrase));
                if usb {
                    usb_set_recovery_seed(&master_seed)?;
                } else if !cli.direct
                    && try_ipc(
                        &sock_path,
                        &IpcRequest::SetRecoverySeed {
                            master_seed_hex: hex::encode(master_seed),
                        },
                    )
                    .await?
                    .is_some()
                {
                } else {
                    let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                    let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                    client.set_recovery_seed(&master_seed).await?;
                    client.disconnect().await?;
                }
                println!("BIP39 recovery seed restored onto dongle.");
            }
            BackupCmd::Export { file } => {
                let env = if !cli.direct
                    && let Some(data) = try_ipc(&sock_path, &IpcRequest::BackupExport).await?
                {
                    hex::decode(data["envelope_hex"].as_str().unwrap_or(""))?
                } else {
                    let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                    let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                    let e = client.backup_export().await?;
                    client.disconnect().await?;
                    e
                };
                std::fs::write(&file, &env)?;
                println!("Exported Tier-2 AEAD backup ({} bytes) to {}", env.len(), file.display());
            }
            BackupCmd::Import { file } => {
                let env = std::fs::read(&file)?;
                if !cli.direct
                    && try_ipc(
                        &sock_path,
                        &IpcRequest::BackupImport {
                            envelope_hex: hex::encode(&env),
                        },
                    )
                    .await?
                    .is_some()
                {
                    println!("Imported Tier-2 AEAD backup ({} bytes) via opensk-bled", env.len());
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                client.backup_import(&env).await?;
                client.disconnect().await?;
                println!("Imported Tier-2 AEAD backup ({} bytes)", env.len());
            }
        },
        Cmd::Pq { action } => match action {
            PqCmd::Algs => {
                if !cli.direct
                    && let Some(data) = try_ipc(&sock_path, &IpcRequest::PqAlgs).await?
                {
                    println!("Supported PQ COSE algorithms (via IPC): {}", data["algs"]);
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let algs = client.pq_get_algs().await?;
                println!("Supported PQ COSE algorithms: {algs:?} (-48 = ML-DSA-44)");
                client.disconnect().await?;
            }
            PqCmd::Test { rp } => {
                if !cli.direct
                    && let Some(algs_d) = try_ipc(&sock_path, &IpcRequest::PqAlgs).await?
                {
                    println!("1. PQ Algs on dongle (via IPC): {}", algs_d["algs"]);
                    let mk = try_ipc(
                        &sock_path,
                        &IpcRequest::PqMakeCredential { rp_id: rp.clone() },
                    )
                    .await?
                    .ok_or_else(|| anyhow!("IPC closed"))?;
                    let cred_id_hex = mk["cred_id_hex"].as_str().unwrap_or("");
                    let pk = hex::decode(mk["pk_hex"].as_str().unwrap_or(""))?;
                    println!("2. ML-DSA-44 MakeCredential ({rp}): pk={} B", pk.len());
                    let challenge = sha256(b"opensk-ble-pq-challenge-v1");
                    let ga = try_ipc(
                        &sock_path,
                        &IpcRequest::PqGetAssertion {
                            rp_id: rp.clone(),
                            cred_id_hex: cred_id_hex.into(),
                            client_data_hash_hex: hex::encode(challenge),
                        },
                    )
                    .await?
                    .ok_or_else(|| anyhow!("IPC closed"))?;
                    let sig = hex::decode(ga["sig_hex"].as_str().unwrap_or(""))?;
                    println!("3. ML-DSA-44 GetAssertion: sig={} B", sig.len());
                    let ok = mldsa44_verify_assertion(&pk, &sha256(rp.as_bytes()), &challenge, &sig);
                    println!("4. Host FIPS 204 ML-DSA-44 verify: {ok}");
                    if !ok {
                        bail!("ML-DSA-44 verification failed!");
                    }
                    return Ok(());
                }
                let pairing = load_or_migrate_pairing(&cfg_path, &store)?;
                let mut client = BleCompanionClient::connect(&pairing, cli.chunk_size).await?;
                let algs = client.pq_get_algs().await?;
                println!("1. PQ Algs on dongle: {algs:?}");
                let (cred_id, pk) = client.pq_make_credential(&rp).await?;
                println!("2. ML-DSA-44 MakeCredential ({rp}): pk={} B", pk.len());
                let challenge = sha256(b"opensk-ble-pq-challenge-v1");
                let sig = client.pq_get_assertion(&rp, &cred_id, &challenge).await?;
                println!("3. ML-DSA-44 GetAssertion: sig={} B", sig.len());
                let ok = mldsa44_verify_assertion(&pk, &sha256(rp.as_bytes()), &challenge, &sig);
                println!("4. Host FIPS 204 ML-DSA-44 verify: {ok}");
                client.disconnect().await?;
                if !ok {
                    bail!("ML-DSA-44 verification failed!");
                }
            }
        },
    }

    Ok(())
}
