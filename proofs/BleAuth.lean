/-
  Formal Verification of `crates/core-fsm/src/ble_auth.rs`
  (App-Authorized Presence & Authenticated Noise_XXhfs BLE Session Gate).
  Zero `sorry`s.
-/

namespace OpenSkBleProofs.BleAuth

inductive PresenceMode where
  | hardwareButton
  | appAuthorized
  deriving DecidableEq, Repr

inductive CredProtectPolicy where
  | uvOptional
  | uvOptionalWithCredIdList
  | uvRequired
  deriving DecidableEq, Repr

inductive BleAuthOperation where
  | getInfo
  | createCredential
  | signAssertion
  | oathOp
  | backupOp
  deriving DecidableEq, Repr

structure BleAuthContext where
  presence_mode : PresenceMode
  session_authenticated : Bool
  peer_pinned : Bool
  app_presence_approved : Bool
  hardware_button_pressed : Bool
  uv_satisfied : Bool
  always_uv : Bool
  cred_protect : CredProtectPolicy
  deriving DecidableEq, Repr

inductive BleAuthDecision where
  | allow
  | denyUnauthenticatedSession
  | denyUnpinnedPeer
  | denyPresenceRequired
  | denyUvRequired
  deriving DecidableEq, Repr

def presence_ok (ctx : BleAuthContext) : Bool :=
  match ctx.presence_mode with
  | PresenceMode.hardwareButton => ctx.hardware_button_pressed
  | PresenceMode.appAuthorized => ctx.app_presence_approved

def authorize_ble_op (ctx : BleAuthContext) (op : BleAuthOperation) : BleAuthDecision :=
  if !ctx.peer_pinned then
    BleAuthDecision.denyUnpinnedPeer
  else if !ctx.session_authenticated then
    BleAuthDecision.denyUnauthenticatedSession
  else
    match op with
    | BleAuthOperation.getInfo => BleAuthDecision.allow
    | BleAuthOperation.oathOp | BleAuthOperation.backupOp =>
        if !presence_ok ctx then
          BleAuthDecision.denyPresenceRequired
        else if ctx.always_uv && !ctx.uv_satisfied then
          BleAuthDecision.denyUvRequired
        else
          BleAuthDecision.allow
    | BleAuthOperation.createCredential | BleAuthOperation.signAssertion =>
        if !presence_ok ctx then
          BleAuthDecision.denyPresenceRequired
        else
          let uv_required := ctx.always_uv || (ctx.cred_protect == CredProtectPolicy.uvRequired)
          if uv_required && !ctx.uv_satisfied then
            BleAuthDecision.denyUvRequired
          else
            BleAuthDecision.allow

-- ============================================================================
-- THEOREM: BLE signing & credential creation ALWAYS require:
--   1. Pinned companion peer (`peer_pinned = true`)
--   2. Authenticated Noise_XXhfs session (`session_authenticated = true`)
--   3. Presence satisfied (`presence_ok ctx = true`)
--   4. UV satisfied whenever `always_uv = true` or `cred_protect = uvRequired`
-- ============================================================================
theorem ble_auth_requires_authenticated_session
    (ctx : BleAuthContext)
    (op : BleAuthOperation)
    (hop : op = BleAuthOperation.createCredential ∨ op = BleAuthOperation.signAssertion)
    (hallow : authorize_ble_op ctx op = BleAuthDecision.allow) :
    ctx.peer_pinned = true ∧
    ctx.session_authenticated = true ∧
    presence_ok ctx = true ∧
    ((ctx.always_uv = true ∨ ctx.cred_protect = CredProtectPolicy.uvRequired) →
      ctx.uv_satisfied = true) := by
  rcases hop with rfl | rfl <;>
  · unfold authorize_ble_op at hallow
    cases hp : ctx.peer_pinned <;> simp [hp] at hallow
    cases hs : ctx.session_authenticated <;> simp [hs] at hallow
    cases hpr : presence_ok ctx <;> simp [hpr] at hallow
    refine ⟨rfl, rfl, rfl, ?_⟩
    intro huv
    cases hu : ctx.uv_satisfied
    · rcases huv with ha | hc
      · simp [ha, hu] at hallow
      · simp [hc, hu] at hallow
    · rfl

end OpenSkBleProofs.BleAuth
