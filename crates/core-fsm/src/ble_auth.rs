//! Formally verifiable BLE App-Authorized Presence & Session Gate (Aeneas-compatible).
//! Zero unsafe, zero panics, pure total state transitions.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresenceMode {
    /// Physical dongle button required.
    HardwareButton,
    /// Authenticated companion app approval over Noise_XXhfs BLE session.
    AppAuthorized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredProtectPolicy {
    UserVerificationOptional,
    UserVerificationOptionalWithCredIdList,
    UserVerificationRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleAuthOperation {
    GetInfo,
    CreateCredential,
    SignAssertion,
    OathOp,
    BackupOp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BleAuthContext {
    pub presence_mode: PresenceMode,
    pub session_authenticated: bool,
    pub peer_pinned: bool,
    pub app_presence_approved: bool,
    pub hardware_button_pressed: bool,
    pub uv_satisfied: bool,
    pub always_uv: bool,
    pub cred_protect: CredProtectPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleAuthDecision {
    Allow,
    DenyUnauthenticatedSession,
    DenyUnpinnedPeer,
    DenyPresenceRequired,
    DenyUvRequired,
}

/// Core security gate:
/// Theorem `ble_auth_requires_authenticated_session`:
/// `authorize_ble_op` NEVER returns `Allow` for `CreateCredential` or `SignAssertion`
/// unless `session_authenticated == true`, `peer_pinned == true`, presence is satisfied
/// according to `presence_mode`, and (`uv_satisfied == true` whenever
/// `cred_protect == UserVerificationRequired` or `always_uv == true`).
pub fn authorize_ble_op(ctx: BleAuthContext, op: BleAuthOperation) -> BleAuthDecision {
    if !ctx.peer_pinned {
        return BleAuthDecision::DenyUnpinnedPeer;
    }
    if !ctx.session_authenticated {
        return BleAuthDecision::DenyUnauthenticatedSession;
    }

    match op {
        BleAuthOperation::GetInfo => BleAuthDecision::Allow,
        BleAuthOperation::OathOp | BleAuthOperation::BackupOp => {
            if !presence_ok(ctx) {
                return BleAuthDecision::DenyPresenceRequired;
            }
            if ctx.always_uv && !ctx.uv_satisfied {
                return BleAuthDecision::DenyUvRequired;
            }
            BleAuthDecision::Allow
        }
        BleAuthOperation::CreateCredential | BleAuthOperation::SignAssertion => {
            if !presence_ok(ctx) {
                return BleAuthDecision::DenyPresenceRequired;
            }
            let uv_required = ctx.always_uv
                || matches!(ctx.cred_protect, CredProtectPolicy::UserVerificationRequired);
            if uv_required && !ctx.uv_satisfied {
                return BleAuthDecision::DenyUvRequired;
            }
            BleAuthDecision::Allow
        }
    }
}

pub fn presence_ok(ctx: BleAuthContext) -> bool {
    match ctx.presence_mode {
        PresenceMode::HardwareButton => ctx.hardware_button_pressed,
        PresenceMode::AppAuthorized => ctx.app_presence_approved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_ctx() -> BleAuthContext {
        BleAuthContext {
            presence_mode: PresenceMode::AppAuthorized,
            session_authenticated: true,
            peer_pinned: true,
            app_presence_approved: true,
            hardware_button_pressed: false,
            uv_satisfied: true,
            always_uv: false,
            cred_protect: CredProtectPolicy::UserVerificationOptional,
        }
    }

    #[test]
    fn denies_unauthenticated_or_unpinned_signing() {
        let mut c = base_ctx();
        c.session_authenticated = false;
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::SignAssertion),
            BleAuthDecision::DenyUnauthenticatedSession
        );
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::CreateCredential),
            BleAuthDecision::DenyUnauthenticatedSession
        );

        let mut c2 = base_ctx();
        c2.peer_pinned = false;
        assert_eq!(
            authorize_ble_op(c2, BleAuthOperation::SignAssertion),
            BleAuthDecision::DenyUnpinnedPeer
        );
    }

    #[test]
    fn enforces_uv_when_required_or_always_uv() {
        let mut c = base_ctx();
        c.uv_satisfied = false;
        c.cred_protect = CredProtectPolicy::UserVerificationRequired;
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::SignAssertion),
            BleAuthDecision::DenyUvRequired
        );

        let mut c2 = base_ctx();
        c2.uv_satisfied = false;
        c2.always_uv = true;
        assert_eq!(
            authorize_ble_op(c2, BleAuthOperation::CreateCredential),
            BleAuthDecision::DenyUvRequired
        );
    }

    #[test]
    fn allows_app_authorized_presence_without_button() {
        let c = base_ctx();
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::SignAssertion),
            BleAuthDecision::Allow
        );
    }

    #[test]
    fn enforces_hardware_button_in_button_mode() {
        let mut c = base_ctx();
        c.presence_mode = PresenceMode::HardwareButton;
        c.hardware_button_pressed = false;
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::SignAssertion),
            BleAuthDecision::DenyPresenceRequired
        );
        c.hardware_button_pressed = true;
        assert_eq!(
            authorize_ble_op(c, BleAuthOperation::SignAssertion),
            BleAuthDecision::Allow
        );
    }
}
