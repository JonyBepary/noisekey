#![no_std]

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OathAlg {
    Sha1,
    Sha256,
}

/// RFC 4226 HOTP / RFC 6238 TOTP (counter = unix_time / period).
pub fn compute_otp(alg: OathAlg, secret: &[u8], counter: u64, digits: u8) -> u32 {
    let msg = counter.to_be_bytes();
    let (hash_bytes, len) = match alg {
        OathAlg::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC key");
            mac.update(&msg);
            let res = mac.finalize().into_bytes();
            let mut buf = [0u8; 32];
            buf[..20].copy_from_slice(&res);
            (buf, 20usize)
        }
        OathAlg::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
            mac.update(&msg);
            let res = mac.finalize().into_bytes();
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&res);
            (buf, 32usize)
        }
    };

    let offset = (hash_bytes[len - 1] & 0x0F) as usize;
    let bin_code: u32 = (((hash_bytes[offset] & 0x7F) as u32) << 24)
        | ((hash_bytes[offset + 1] as u32) << 16)
        | ((hash_bytes[offset + 2] as u32) << 8)
        | (hash_bytes[offset + 3] as u32);

    let modulo: u32 = match digits {
        8 => 100_000_000,
        7 => 10_000_000,
        _ => 1_000_000,
    };
    bin_code % modulo
}

/// OpenPGP Card v3.4 3-slot key metadata (timestamps persisted in Tier-2 backup).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPgpSlot {
    Signature,
    Encryption,
    Authentication,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPgpSlotMeta {
    pub slot: OpenPgpSlot,
    pub created_unix: u32,
    pub fingerprint: [u8; 20],
    pub touch_required: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_hotp_test_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(compute_otp(OathAlg::Sha1, secret, 0, 6), 755224);
        assert_eq!(compute_otp(OathAlg::Sha1, secret, 1, 6), 287082);
        assert_eq!(compute_otp(OathAlg::Sha1, secret, 2, 6), 359152);
    }
}
