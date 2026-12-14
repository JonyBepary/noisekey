//! Bounded-depth canonical CBOR validator and reader (RFC 8949 / CTAP2).
//! Written with pure structural recursion (zero unsafe, zero panics, zero nested loops)
//! for 100% error-free Charon + Aeneas -> Lean 4 translation.

pub const MAX_CBOR_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CborError {
    UnexpectedEof,
    NonCanonical,
    UnsupportedIndefinite,
    UnsupportedTag,
    DepthExceeded,
    TrailingBytes,
    TypeMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CborHeader {
    pub major: u8,
    pub arg: u64,
    pub next_offset: usize,
}

pub fn read_header(buf: &[u8], offset: usize) -> Result<CborHeader, CborError> {
    if offset >= buf.len() {
        return Err(CborError::UnexpectedEof);
    }
    let ib = buf[offset];
    let major = ib >> 5;
    let ai = ib & 0x1F;
    let pos = offset + 1;

    if ai < 24 {
        return Ok(CborHeader {
            major,
            arg: ai as u64,
            next_offset: pos,
        });
    }
    if ai == 24 {
        if pos >= buf.len() {
            return Err(CborError::UnexpectedEof);
        }
        let val = buf[pos] as u64;
        if val < 24 {
            return Err(CborError::NonCanonical);
        }
        return Ok(CborHeader {
            major,
            arg: val,
            next_offset: pos + 1,
        });
    }
    if ai == 25 {
        if buf.len().saturating_sub(pos) < 2 {
            return Err(CborError::UnexpectedEof);
        }
        let val = ((buf[pos] as u64) << 8) | (buf[pos + 1] as u64);
        if val <= 0xFF {
            return Err(CborError::NonCanonical);
        }
        return Ok(CborHeader {
            major,
            arg: val,
            next_offset: pos + 2,
        });
    }
    if ai == 26 {
        if buf.len().saturating_sub(pos) < 4 {
            return Err(CborError::UnexpectedEof);
        }
        let val = ((buf[pos] as u64) << 24)
            | ((buf[pos + 1] as u64) << 16)
            | ((buf[pos + 2] as u64) << 8)
            | (buf[pos + 3] as u64);
        if val <= 0xFFFF {
            return Err(CborError::NonCanonical);
        }
        return Ok(CborHeader {
            major,
            arg: val,
            next_offset: pos + 4,
        });
    }
    if ai == 27 {
        if buf.len().saturating_sub(pos) < 8 {
            return Err(CborError::UnexpectedEof);
        }
        let val = ((buf[pos] as u64) << 56)
            | ((buf[pos + 1] as u64) << 48)
            | ((buf[pos + 2] as u64) << 40)
            | ((buf[pos + 3] as u64) << 32)
            | ((buf[pos + 4] as u64) << 24)
            | ((buf[pos + 5] as u64) << 16)
            | ((buf[pos + 6] as u64) << 8)
            | (buf[pos + 7] as u64);
        if val <= 0xFFFF_FFFF {
            return Err(CborError::NonCanonical);
        }
        return Ok(CborHeader {
            major,
            arg: val,
            next_offset: pos + 8,
        });
    }
    if ai == 31 {
        return Err(CborError::UnsupportedIndefinite);
    }
    Err(CborError::NonCanonical)
}

pub fn read_uint(buf: &[u8], offset: usize) -> Result<(u64, usize), CborError> {
    let hdr = read_header(buf, offset)?;
    if hdr.major != 0 {
        return Err(CborError::TypeMismatch);
    }
    Ok((hdr.arg, hdr.next_offset))
}

pub fn read_bytes<'a>(buf: &'a [u8], offset: usize) -> Result<(&'a [u8], usize), CborError> {
    let hdr = read_header(buf, offset)?;
    if hdr.major != 2 {
        return Err(CborError::TypeMismatch);
    }
    let avail = buf.len().saturating_sub(hdr.next_offset);
    if hdr.arg > avail as u64 {
        return Err(CborError::UnexpectedEof);
    }
    let end = hdr.next_offset + (hdr.arg as usize);
    Ok((&buf[hdr.next_offset..end], end))
}

fn validate_items(
    buf: &[u8],
    offset: usize,
    count: usize,
    depth_left: usize,
) -> Result<usize, CborError> {
    if count == 0 {
        return Ok(offset);
    }
    let next = validate_item(buf, offset, depth_left)?;
    validate_items(buf, next, count - 1, depth_left)
}

fn validate_item(buf: &[u8], offset: usize, depth_left: usize) -> Result<usize, CborError> {
    let hdr = read_header(buf, offset)?;
    match hdr.major {
        0 | 1 | 7 => Ok(hdr.next_offset),
        2 | 3 => {
            let avail = buf.len().saturating_sub(hdr.next_offset);
            if hdr.arg > avail as u64 {
                return Err(CborError::UnexpectedEof);
            }
            Ok(hdr.next_offset + (hdr.arg as usize))
        }
        4 => {
            if depth_left == 0 {
                return Err(CborError::DepthExceeded);
            }
            let avail = buf.len().saturating_sub(hdr.next_offset);
            if hdr.arg > avail as u64 {
                return Err(CborError::UnexpectedEof);
            }
            validate_items(buf, hdr.next_offset, hdr.arg as usize, depth_left - 1)
        }
        5 => {
            if depth_left == 0 {
                return Err(CborError::DepthExceeded);
            }
            let avail = buf.len().saturating_sub(hdr.next_offset);
            let items = match hdr.arg.checked_mul(2) {
                Some(v) if v <= avail as u64 => v as usize,
                _ => return Err(CborError::UnexpectedEof),
            };
            validate_items(buf, hdr.next_offset, items, depth_left - 1)
        }
        6 => Err(CborError::UnsupportedTag),
        _ => Err(CborError::NonCanonical),
    }
}

pub fn validate_canonical(buf: &[u8]) -> Result<(), CborError> {
    let end = validate_item(buf, 0, MAX_CBOR_DEPTH)?;
    if end != buf.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(())
}
