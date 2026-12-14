//! Cancellable App-Authorized User Presence approval & CTAP2 CBOR summary extraction.
//!
//! Security property: RP ID and username are ALWAYS parsed locally from raw CTAP2 CBOR bytes
//! (never trusted from an unauthenticated summary string) and approval runs outside the BLE lock.

use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;

use tokio::process::Command;
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctap2Summary {
    pub op_name: &'static str,
    pub rp_id: Option<String>,
    pub user_name: Option<String>,
    pub requires_approval: bool,
}

#[derive(Debug, Clone)]
pub struct ApprovalPrompt {
    pub title: String,
    pub operation: String,
    pub site: Option<String>,
    pub account: Option<String>,
    pub caller: String,
}

/// Parses raw CTAP2 CBOR command bytes to extract human-readable operation, `rpId`, and `user.name`.
pub fn parse_ctap2_summary(payload: &[u8]) -> Ctap2Summary {
    let cmd = payload.first().copied().unwrap_or(0);
    let mut summary = match cmd {
        0x01 => Ctap2Summary {
            op_name: "Create Passkey (MakeCredential)",
            rp_id: None,
            user_name: None,
            requires_approval: true,
        },
        0x02 => Ctap2Summary {
            op_name: "Sign In (GetAssertion)",
            rp_id: None,
            user_name: None,
            requires_approval: true,
        },
        0x04 => Ctap2Summary {
            op_name: "GetInfo",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
        0x06 => Ctap2Summary {
            op_name: "ClientPIN",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
        0x07 => Ctap2Summary {
            op_name: "Factory Reset",
            rp_id: None,
            user_name: None,
            requires_approval: true,
        },
        0x08 => Ctap2Summary {
            op_name: "GetNextAssertion",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
        0x0A => Ctap2Summary {
            op_name: "CredentialManagement",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
        0x0B => Ctap2Summary {
            op_name: "Selection",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
        _ => Ctap2Summary {
            op_name: "CTAP2 Command",
            rp_id: None,
            user_name: None,
            requires_approval: false,
        },
    };

    if payload.len() < 2 {
        return summary;
    }

    let Ok(val) = sk_cbor::read(&payload[1..]) else {
        return summary;
    };
    let Some(entries) = val.extract_map() else {
        return summary;
    };

    match cmd {
        0x01 => {
            for (k, v) in entries {
                match k.extract_unsigned() {
                    Some(2) => {
                        if let Some(rp_map) = v.extract_map() {
                            for (rk, rv) in rp_map {
                                if rk.extract_text_string().as_deref() == Some("id") {
                                    summary.rp_id = rv.extract_text_string();
                                }
                            }
                        }
                    }
                    Some(3) => {
                        if let Some(u_map) = v.extract_map() {
                            let mut name = None;
                            let mut display = None;
                            for (uk, uv) in u_map {
                                match uk.extract_text_string().as_deref() {
                                    Some("name") => name = uv.extract_text_string(),
                                    Some("displayName") => display = uv.extract_text_string(),
                                    _ => {}
                                }
                            }
                            summary.user_name = name.or(display);
                        }
                    }
                    _ => {}
                }
            }
        }
        0x02 => {
            for (k, v) in entries {
                if k.extract_unsigned() == Some(1) {
                    summary.rp_id = v.extract_text_string();
                }
            }
        }
        _ => {}
    }

    summary
}

/// Pluggable async, cancellable user approval handler.
pub trait ApprovalHandler: Send + Sync {
    fn approve(
        &self,
        prompt: ApprovalPrompt,
        cancel_rx: oneshot::Receiver<()>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

/// Always-approve or always-deny policy (for automated tests or explicit `--auto-approve`).
pub struct StaticApprovalHandler {
    pub allow: bool,
}

impl ApprovalHandler for StaticApprovalHandler {
    fn approve(
        &self,
        _prompt: ApprovalPrompt,
        _cancel_rx: oneshot::Receiver<()>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        let allow = self.allow;
        Box::pin(async move { allow })
    }
}

/// Polkit action ID installed by `deploy/org.opensk-ble.companion.policy`.
pub const POLKIT_APPROVE_ACTION: &str = "org.opensk-ble.companion.approve";
pub const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/org.opensk-ble.companion.policy";

/// Desktop Linux OS approval handler:
/// 1. Sends a Wayland-safe desktop notification (`notify-send`) so the user sees the parsed `rpId`,
///    account, and caller without relying on focus stealing.
/// 2. Primary path: invokes the OS-native Polkit authentication agent (`pkcheck` on
///    `org.opensk-ble.companion.approve`, `auth_self` = fingerprint `fprintd` or user password),
///    which the compositor natively focuses and protects against synthetic X11 clicks.
/// 3. Fallback path (only before Polkit policy is installed): falls back to `zenity --question`.
///    In both paths, `CTAPHID_CANCEL` kills the child process immediately.
pub struct DesktopApprovalHandler {
    pub auto_approve: bool,
}

impl ApprovalHandler for DesktopApprovalHandler {
    fn approve(
        &self,
        prompt: ApprovalPrompt,
        cancel_rx: oneshot::Receiver<()>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        let auto = self.auto_approve;
        Box::pin(async move {
            if auto {
                return true;
            }
            let site = prompt.site.as_deref().unwrap_or("(n/a)");
            let mut summary_line = format!("{} — {}", prompt.operation, site);
            if let Some(acc) = &prompt.account {
                summary_line.push_str(&format!(" ({acc})"));
            }

            // 1. Always emit an OS desktop notification (Wayland/X11 safe, no focus stealing).
            if std::path::Path::new("/usr/bin/notify-send").exists() {
                let _ = Command::new("/usr/bin/notify-send")
                    .args([
                        "--app-name=OpenSK-BLE",
                        "--urgency=critical",
                        "--expire-time=8000",
                        &prompt.title,
                        &format!("{summary_line}\nCaller: {}", prompt.caller),
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }

            // 2. Primary OS-native authentication via Polkit (`fprintd` / user password).
            if std::path::Path::new("/usr/bin/pkcheck").exists()
                && std::path::Path::new(POLKIT_POLICY_PATH).exists()
            {
                let pid_str = std::process::id().to_string();
                let mut cmd = Command::new("/usr/bin/pkcheck");
                cmd.args([
                    "--action-id",
                    POLKIT_APPROVE_ACTION,
                    "--process",
                    &pid_str,
                    "--allow-user-interaction",
                    "--detail",
                    "operation",
                    &prompt.operation,
                    "--detail",
                    "site",
                    site,
                    "--detail",
                    "caller",
                    &prompt.caller,
                ]);
                if let Some(acc) = &prompt.account {
                    cmd.args(["--detail", "account", acc]);
                }
                if let Ok(mut child) = cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    return tokio::select! {
                        status = child.wait() => status.map(|s| s.success()).unwrap_or(false),
                        _ = cancel_rx => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            false
                        }
                    };
                }
            }

            // 3. Fallback when Polkit policy is not yet installed.
            if !std::path::Path::new("/usr/bin/zenity").exists()
                || (std::env::var_os("DISPLAY").is_none()
                    && std::env::var_os("WAYLAND_DISPLAY").is_none())
            {
                return false;
            }

            let mut body = format!(
                "Operation: {}\nWebsite: {}\nCaller: {}",
                prompt.operation, site, prompt.caller
            );
            if let Some(acc) = &prompt.account {
                body.push_str(&format!("\nAccount: {acc}"));
            }
            body.push_str("\n\nApprove signing on your nRF52840 OpenSK-BLE key?");

            let Ok(mut child) = Command::new("/usr/bin/zenity")
                .args([
                    "--question",
                    &format!("--title={}", prompt.title),
                    "--ok-label=Approve",
                    "--cancel-label=Deny",
                    "--timeout=30",
                    "--no-markup",
                    &format!("--text={body}"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                return false;
            };

            tokio::select! {
                status = child.wait() => status.map(|s| s.success()).unwrap_or(false),
                _ = cancel_rx => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    false
                }
            }
        })
    }
}
