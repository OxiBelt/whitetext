//! The DER of an `RSAPublicKey` (RFC 8017 Appendix A.1.1), the form in which
//! the providers take and give RSA keys.

use alloc::vec::Vec;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// The DER of the key with the modulus `n` and the exponent `e`, positive
/// integers without leading zeros.
pub(super) fn write_rsa(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(n.len() + e.len() + 10);
    for integer in [n, e] {
        // A first bit that is set would make the integer negative.
        let sign: &[u8] = match integer.first() {
            Some(first) if first & 0x80 == 0 => &[],
            _ => &[0],
        };
        element(INTEGER, &[sign, integer], &mut content);
    }
    let mut der = Vec::with_capacity(content.len() + 4);
    element(SEQUENCE, &[&content], &mut der);
    der
}

/// Appends the element with `tag` and the concatenation of `parts`.
fn element(tag: u8, parts: &[&[u8]], out: &mut Vec<u8>) {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    out.push(tag);
    let bytes = len.to_be_bytes();
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let skip = bytes.iter().take_while(|byte| **byte == 0).count();
            // At most 8 bytes of length.
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
    }
    for part in parts {
        out.extend_from_slice(part);
    }
}

/// The modulus and the exponent of an `RSAPublicKey`, without leading zeros.
pub(super) fn read_rsa(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (content, rest) = read(SEQUENCE, der)?;
    let (n, exponent) = read(INTEGER, content)?;
    let (e, end) = read(INTEGER, exponent)?;
    if !rest.is_empty() || !end.is_empty() {
        return None;
    }
    let positive = |integer: &'_ [u8]| match integer {
        [0, rest @ ..] => !rest.is_empty() && rest[0] & 0x80 != 0,
        [first, ..] => first & 0x80 == 0,
        [] => false,
    };
    if !positive(n) || !positive(e) {
        return None;
    }
    Some((
        n.strip_prefix(&[0]).unwrap_or(n),
        e.strip_prefix(&[0]).unwrap_or(e),
    ))
}

/// The content of the element with `tag` that `der` starts with, and what
/// comes after it.
fn read(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = der.split_first_chunk::<2>()?;
    if found != tag {
        return None;
    }
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (len, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let len = len.iter().try_fold(0usize, |len, byte| {
                Some(len.checked_mul(256)? | usize::from(*byte))
            })?;
            (len, rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}
