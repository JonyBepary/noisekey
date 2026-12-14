//! Pure sans-IO step dispatcher for the verified core.

use crate::pin_fsm::{self, PinOutcome, PinState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceState {
    pub pin: PinState,
    pub uv_token_active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceEvent {
    PowerCycle,
    SetPin {
        pin_len: u8,
        pin_hash: [u8; 16],
    },
    ChangePin {
        current_hash: [u8; 16],
        new_pin_len: u8,
        new_pin_hash: [u8; 16],
    },
    VerifyPin {
        pin_hash: [u8; 16],
    },
    SetMinPinLen {
        new_min: u8,
        force_change: bool,
    },
    FactoryResetConfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAction {
    None,
    PersistPinAndRespond(PinOutcome),
    Respond(PinOutcome),
    WipeKvStoreAndRespondOk,
}

impl DeviceState {
    pub const fn new() -> Self {
        Self {
            pin: PinState::new(),
            uv_token_active: false,
        }
    }
}

pub fn step(mut state: DeviceState, event: DeviceEvent) -> (DeviceState, DeviceAction) {
    match event {
        DeviceEvent::PowerCycle => {
            state.pin = pin_fsm::on_power_cycle(state.pin);
            state.uv_token_active = false;
            (state, DeviceAction::None)
        }
        DeviceEvent::SetPin { pin_len, pin_hash } => {
            let prev_pin = state.pin;
            let (next_pin, outcome) = pin_fsm::set_pin(state.pin, pin_len, pin_hash);
            state.pin = next_pin;
            if next_pin != prev_pin {
                (state, DeviceAction::PersistPinAndRespond(outcome))
            } else {
                (state, DeviceAction::Respond(outcome))
            }
        }
        DeviceEvent::ChangePin {
            current_hash,
            new_pin_len,
            new_pin_hash,
        } => {
            let prev_pin = state.pin;
            let (next_pin, outcome) =
                pin_fsm::change_pin(state.pin, current_hash, new_pin_len, new_pin_hash);
            state.pin = next_pin;
            if next_pin != prev_pin {
                (state, DeviceAction::PersistPinAndRespond(outcome))
            } else {
                (state, DeviceAction::Respond(outcome))
            }
        }
        DeviceEvent::VerifyPin { pin_hash } => {
            let prev_pin = state.pin;
            let (next_pin, outcome) = pin_fsm::verify_pin(state.pin, pin_hash);
            state.pin = next_pin;
            state.uv_token_active = matches!(
                outcome,
                PinOutcome::Verified | PinOutcome::VerifiedChangeRequired
            );
            // Persist ONLY when persistent PIN state actually mutated (prevents flash wear
            // on repeated already-blocked attempts while guaranteeing persist-before-reply).
            if next_pin != prev_pin {
                (state, DeviceAction::PersistPinAndRespond(outcome))
            } else {
                (state, DeviceAction::Respond(outcome))
            }
        }
        DeviceEvent::SetMinPinLen {
            new_min,
            force_change,
        } => {
            let prev_pin = state.pin;
            let (next_pin, outcome) = pin_fsm::set_min_pin_len(state.pin, new_min, force_change);
            state.pin = next_pin;
            if next_pin != prev_pin {
                (state, DeviceAction::PersistPinAndRespond(outcome))
            } else {
                (state, DeviceAction::Respond(outcome))
            }
        }
        DeviceEvent::FactoryResetConfirmed => {
            state.pin = pin_fsm::factory_reset();
            state.uv_token_active = false;
            (state, DeviceAction::WipeKvStoreAndRespondOk)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{read_bytes, read_uint, validate_canonical, CborError};
    use crate::cred_id::{
        decode_and_verify_cred_id, encode_cred_id, CredAlg, CredIdError, CredIdParts,
    };

    #[test]
    fn pin_lockout_survives_power_cycle() {
        let mut s = DeviceState::new();
        let good = [0xAAu8; 16];
        let bad = [0x55u8; 16];

        let (s1, act) = step(s, DeviceEvent::SetPin { pin_len: 6, pin_hash: good });
        s = s1;
        assert_eq!(act, DeviceAction::PersistPinAndRespond(PinOutcome::Ok));

        // 3 consecutive fails -> PinAuthBlocked
        for i in 0..3 {
            let (sn, act) = step(s, DeviceEvent::VerifyPin { pin_hash: bad });
            s = sn;
            if i < 2 {
                assert!(matches!(
                    act,
                    DeviceAction::PersistPinAndRespond(PinOutcome::PinInvalid { .. })
                ));
            } else {
                assert_eq!(
                    act,
                    DeviceAction::PersistPinAndRespond(PinOutcome::PinAuthBlocked)
                );
            }
        }
        // Power cycle clears throttle, keeps 5 retries
        let (s2, _) = step(s, DeviceEvent::PowerCycle);
        s = s2;
        assert_eq!(s.pin.retries_remaining, 5);
        assert_eq!(s.pin.consecutive_fails, 0);

        // Burn remaining 5 retries (3 + power cycle + 2)
        for _ in 0..3 {
            let (sn, _) = step(s, DeviceEvent::VerifyPin { pin_hash: bad });
            s = sn;
        }
        let (s3, _) = step(s, DeviceEvent::PowerCycle);
        s = s3;
        for _ in 0..2 {
            let (sn, _) = step(s, DeviceEvent::VerifyPin { pin_hash: bad });
            s = sn;
        }
        assert_eq!(s.pin.retries_remaining, 0);

        // Power cycle MUST NOT restore retries when blocked, and must NOT write flash again
        let (s4, _) = step(s, DeviceEvent::PowerCycle);
        let (_, act) = step(s4, DeviceEvent::VerifyPin { pin_hash: good });
        assert_eq!(act, DeviceAction::Respond(PinOutcome::PinBlocked));
    }

    #[test]
    fn canonical_cbor_accepts_valid_and_rejects_noncanonical() {
        assert_eq!(validate_canonical(&[0xA1, 0x01, 0x62, 0x68, 0x69]), Ok(()));
        assert_eq!(validate_canonical(&[0xA0]), Ok(()));
        assert_eq!(validate_canonical(&[0x18, 0x05]), Err(CborError::NonCanonical));
        assert_eq!(
            validate_canonical(&[0x9F, 0xFF]),
            Err(CborError::UnsupportedIndefinite)
        );
        assert_eq!(validate_canonical(&[0x01, 0x02]), Err(CborError::TrailingBytes));
        assert_eq!(read_uint(&[0x18, 0x2A], 0), Ok((42, 2)));
        assert_eq!(read_bytes(&[0x42, 0xDE, 0xAD], 0), Ok((&[0xDE, 0xAD][..], 3)));
    }

    #[test]
    fn cred_id_roundtrip_and_tamper_rejection() {
        let parts = CredIdParts {
            alg: CredAlg::MlDsa44,
            nonce: [0x11; 16],
            flags: 0x0003,
            rp_id_prefix: [0x22; 12],
            mac: [0x33; 16],
        };
        let encoded = encode_cred_id(&parts);
        let decoded = decode_and_verify_cred_id(&encoded, &[0x22; 12], &[0x33; 16]).unwrap();
        assert_eq!(decoded, parts);

        assert_eq!(
            decode_and_verify_cred_id(&encoded, &[0x22; 12], &[0x44; 16]),
            Err(CredIdError::InvalidMac)
        );
        assert_eq!(
            decode_and_verify_cred_id(&encoded, &[0x99; 12], &[0x33; 16]),
            Err(CredIdError::RpMismatch)
        );
    }
}
