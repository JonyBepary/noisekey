//! Pure, Aeneas-verifiable CTAP 2.1 PIN state machine.
//! No unsafe, no interior mutability, no async, no iterator combinators, no panics.

pub const MAX_PIN_RETRIES: u8 = 8;
pub const MAX_CONSECUTIVE_FAILS: u8 = 3;
pub const DEFAULT_MIN_PIN_LEN: u8 = 4;
pub const MAX_PIN_LEN: u8 = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinState {
    pub is_set: bool,
    pub retries_remaining: u8,
    pub consecutive_fails: u8,
    pub min_pin_len: u8,
    pub force_pin_change: bool,
    pub pin_hash: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinOutcome {
    Ok,
    Verified,
    VerifiedChangeRequired,
    PinNotSet,
    PinAlreadySet,
    PinPolicyViolation,
    PinInvalid { retries_left: u8 },
    PinAuthBlocked,
    PinBlocked,
}

impl PinState {
    pub const fn new() -> Self {
        Self {
            is_set: false,
            retries_remaining: MAX_PIN_RETRIES,
            consecutive_fails: 0,
            min_pin_len: DEFAULT_MIN_PIN_LEN,
            force_pin_change: false,
            pin_hash: [0u8; 16],
        }
    }
}

/// Bounded constant-time 16-byte comparison (explicit loop for Aeneas translation).
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Power cycle clears the 3-attempt throttle but NEVER restores total retries.
pub fn on_power_cycle(mut state: PinState) -> PinState {
    state.consecutive_fails = 0;
    state
}

pub fn set_min_pin_len(mut state: PinState, new_min: u8, force_change: bool) -> (PinState, PinOutcome) {
    if new_min < state.min_pin_len || new_min > MAX_PIN_LEN {
        return (state, PinOutcome::PinPolicyViolation);
    }
    state.min_pin_len = new_min;
    if force_change {
        state.force_pin_change = true;
    }
    (state, PinOutcome::Ok)
}

pub fn set_pin(
    mut state: PinState,
    new_pin_len: u8,
    new_pin_hash: [u8; 16],
) -> (PinState, PinOutcome) {
    if state.is_set {
        return (state, PinOutcome::PinAlreadySet);
    }
    if new_pin_len < state.min_pin_len || new_pin_len > MAX_PIN_LEN {
        return (state, PinOutcome::PinPolicyViolation);
    }
    state.is_set = true;
    state.retries_remaining = MAX_PIN_RETRIES;
    state.consecutive_fails = 0;
    state.force_pin_change = false;
    state.pin_hash = new_pin_hash;
    (state, PinOutcome::Ok)
}

pub fn change_pin(
    mut state: PinState,
    current_hash: [u8; 16],
    new_pin_len: u8,
    new_pin_hash: [u8; 16],
) -> (PinState, PinOutcome) {
    let (after_verify, outcome) = verify_pin(state, current_hash);
    state = after_verify;
    match outcome {
        PinOutcome::Verified | PinOutcome::VerifiedChangeRequired => {
            if new_pin_len < state.min_pin_len || new_pin_len > MAX_PIN_LEN {
                return (state, PinOutcome::PinPolicyViolation);
            }
            state.pin_hash = new_pin_hash;
            state.force_pin_change = false;
            (state, PinOutcome::Ok)
        }
        other => (state, other),
    }
}

pub fn verify_pin(
    mut state: PinState,
    candidate_hash: [u8; 16],
) -> (PinState, PinOutcome) {
    if !state.is_set {
        return (state, PinOutcome::PinNotSet);
    }
    if state.retries_remaining == 0 {
        return (state, PinOutcome::PinBlocked);
    }
    if state.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
        return (state, PinOutcome::PinAuthBlocked);
    }

    if ct_eq_16(&state.pin_hash, &candidate_hash) {
        state.retries_remaining = MAX_PIN_RETRIES;
        state.consecutive_fails = 0;
        let outcome = if state.force_pin_change {
            PinOutcome::VerifiedChangeRequired
        } else {
            PinOutcome::Verified
        };
        return (state, outcome);
    }

    state.retries_remaining = state.retries_remaining.saturating_sub(1);
    state.consecutive_fails = state.consecutive_fails.saturating_add(1);

    if state.retries_remaining == 0 {
        (state, PinOutcome::PinBlocked)
    } else if state.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
        (state, PinOutcome::PinAuthBlocked)
    } else {
        (
            state,
            PinOutcome::PinInvalid {
                retries_left: state.retries_remaining,
            },
        )
    }
}

pub fn factory_reset() -> PinState {
    PinState::new()
}
