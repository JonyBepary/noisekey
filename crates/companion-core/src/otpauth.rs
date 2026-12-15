//! Pure-Rust `otpauth://totp/...` URI parser, RFC 4648 Base32 codec, and
//! Apple/CoreBluetooth-compatible `opensk-pair://ble` QR URI builder.

use anyhow::{Result, anyhow, bail};
use rand_core::{OsRng, RngCore};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Parsed `otpauth://totp/...` enrollment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpAuthAccount {
    pub name: String,
    pub issuer: Option<String>,
    pub secret: Vec<u8>,
    pub digits: u8,
    pub period: u64,
    pub sha256: bool,
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignores spaces, hyphens, and `=` padding).
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if matches!(b, b' ' | b'-' | b'=' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => (b.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            other => bail!("Invalid Base32 character '{}'", other as char),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if out.is_empty() {
        bail!("Base32 secret is empty");
    }
    Ok(out)
}

/// Encodes bytes as unpadded uppercase RFC 4648 Base32.
pub fn encode_base32(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a standard `otpauth://totp/<label>?secret=<BASE32>&issuer=...&digits=6&period=30&algorithm=SHA1` URI.
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpAuthAccount> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://")
        .ok_or_else(|| anyhow!("URI must start with otpauth://"))?;
    let (kind, after_kind) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("Missing label in otpauth:// URI"))?;
    if !kind.eq_ignore_ascii_case("totp") {
        bail!("Only otpauth://totp/... accounts are supported (got '{kind}')");
    }

    let (raw_label, query) = after_kind
        .split_once('?')
        .ok_or_else(|| anyhow!("Missing ?secret=... query in otpauth:// URI"))?;
    let label = percent_decode(raw_label);

    let mut secret_b32: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut digits: u8 = 6;
    let mut period: u64 = 30;
    let mut sha256 = false;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret_b32 = Some(val),
            "issuer" => {
                if !val.trim().is_empty() {
                    issuer = Some(val.trim().to_string());
                }
            }
            "digits" => {
                let d: u8 = val.parse().map_err(|_| anyhow!("Invalid digits '{val}'"))?;
                if !matches!(d, 6 | 7 | 8) {
                    bail!("Unsupported OTP digits: {d} (expected 6, 7, or 8)");
                }
                digits = d;
            }
            "period" => {
                let p: u64 = val.parse().map_err(|_| anyhow!("Invalid period '{val}'"))?;
                if p == 0 {
                    bail!("OTP period must be > 0");
                }
                period = p;
            }
            "algorithm" => match val.to_ascii_uppercase().as_str() {
                "SHA1" | "" => sha256 = false,
                "SHA256" => sha256 = true,
                other => bail!("Unsupported OTP algorithm '{other}' (supported: SHA1, SHA256)"),
            },
            _ => {}
        }
    }

    let secret = decode_base32(
        secret_b32
            .as_deref()
            .ok_or_else(|| anyhow!("Missing secret= parameter in otpauth:// URI"))?,
    )?;

    let name = if label.contains(':') {
        label
    } else if let Some(ref iss) = issuer {
        format!("{iss}:{label}")
    } else {
        label
    };
    if name.trim().is_empty() {
        bail!("Account label cannot be empty");
    }

    Ok(OtpAuthAccount {
        name: name.trim().to_string(),
        issuer,
        secret,
        digits,
        period,
        sha256,
    })
}

/// Generates a cryptographically random 80-bit (16 uppercase Base32 chars) one-time SPAKE2+ code,
/// formatted in readable 4-char groups (`XXXX-XXXX-XXXX-XXXX`).
pub fn generate_spake2_code_80bit() -> String {
    let mut raw = [0u8; 10]; // 80 bits -> exact 16 Base32 chars
    OsRng.fill_bytes(&mut raw);
    let b32 = encode_base32(&raw);
    debug_assert_eq!(b32.len(), 16);
    format!(
        "{}-{}-{}-{}",
        &b32[0..4],
        &b32[4..8],
        &b32[8..12],
        &b32[12..16]
    )
}

/// Builds the CoreBluetooth-safe `opensk-pair://ble?v=1&did=<8hex>&code=<16base32>` QR URI.
pub fn build_ble_pairing_uri(did: &[u8; 4], code: &str) -> String {
    let clean_code: String = code
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    format!(
        "opensk-pair://ble?v=1&did={}&code={}",
        hex::encode(did),
        clean_code
    )
}

/// Parses an `opensk-pair://ble?v=1&did=<8hex>&code=<16base32>` QR URI.
pub fn parse_ble_pairing_uri(uri: &str) -> Result<([u8; 4], String)> {
    let trimmed = uri.trim();
    let query = trimmed
        .strip_prefix("opensk-pair://ble?")
        .ok_or_else(|| anyhow!("URI must start with opensk-pair://ble?"))?;
    let mut version: Option<String> = None;
    let mut did_hex: Option<String> = None;
    let mut code: Option<String> = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "v" => version = Some(v.to_string()),
            "did" => did_hex = Some(v.to_string()),
            "code" => code = Some(v.to_string()),
            _ => {}
        }
    }
    if version.as_deref() != Some("1") {
        bail!("Unsupported opensk-pair BLE URI version");
    }
    let did_bytes = hex::decode(did_hex.ok_or_else(|| anyhow!("Missing did"))?)?;
    if did_bytes.len() != 4 {
        bail!("Invalid did length (expected 4 bytes / 8 hex chars)");
    }
    let mut did = [0u8; 4];
    did.copy_from_slice(&did_bytes);
    let code = code.ok_or_else(|| anyhow!("Missing code"))?;
    if code.len() < 16 {
        bail!("SPAKE2+ QR code must have at least 80 bits (16 Base32 chars)");
    }
    Ok((did, code))
}

/// The radio message stores the name length, and flash stores the secret length,
/// as one byte each. Check byte lengths before serializing either field.
pub fn check_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!name.trim().is_empty() && name.len() <= 255, "Account name must be 1–255 bytes");
    Ok(())
}

pub fn check_enrollment(name: &str, secret: &[u8], digits: u8) -> anyhow::Result<()> {
    check_name(name)?;
    anyhow::ensure!((1..=255).contains(&secret.len()), "Secret must be 1–255 bytes");
    anyhow::ensure!((6..=8).contains(&digits), "Expected 6, 7 or 8 digits");
    Ok(())
}

#[test]
fn enrollment_fields_fit_storage() {
    assert!(check_enrollment(&"a".repeat(255), &[1; 255], 8).is_ok());
    assert!(check_enrollment(&"é".repeat(128), &[1], 6).is_err());
    assert!(check_enrollment("key", &[1; 256], 6).is_err());
    assert!(check_enrollment("key", &[], 6).is_err());
    assert!(check_enrollment(" ", &[1], 6).is_err());
    assert!(check_enrollment("key", &[1], 5).is_err());
}
