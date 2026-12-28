//! ECDSA signatures as TLS sends them: the DER `ECDSA-Sig-Value` of RFC
//! 8446 §4.2.3, where the crate's keys use the fixed-length `r || s`.

use alloc::vec::Vec;

/// The DER of the signature `raw`, two integers of one length. The longest,
/// of P-384, is 104 octets, so that every length fits one octet.
pub(super) fn to_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut content = Vec::with_capacity(raw.len() + 6);
    for integer in [r, s] {
        let zeros = integer.iter().take_while(|&&b| b == 0).count();
        // One octet stays of the number zero.
        let digits = &integer[zeros.min(integer.len().saturating_sub(1))..];
        // A leading zero keeps the number positive.
        let sign = digits.first().is_some_and(|&b| b >= 0x80);
        content.extend_from_slice(&[0x02, digits.len() as u8 + u8::from(sign)]);
        if sign {
            content.push(0);
        }
        content.extend_from_slice(digits);
    }
    let mut out = Vec::with_capacity(content.len() + 2);
    out.extend_from_slice(&[0x30, content.len() as u8]);
    out.extend_from_slice(&content);
    out
}

/// The `r || s` of `len` octets of a signature in DER; `None` if it is not
/// the DER of two numbers of at most half as many octets.
pub(super) fn from_der(der: &[u8], len: usize) -> Option<Vec<u8>> {
    let (content, rest) = value(der, 0x30)?;
    let (r, content) = value(content, 0x02)?;
    let (s, content) = value(content, 0x02)?;
    if !rest.is_empty() || !content.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for integer in [r, s] {
        let digits = match integer {
            // Not the shortest, or negative.
            [0, second, ..] if *second < 0x80 => return None,
            [first, ..] if *first >= 0x80 => return None,
            [0, digits @ ..] if !digits.is_empty() => digits,
            digits => digits,
        };
        let padding = (len / 2).checked_sub(digits.len())?;
        if digits.is_empty() {
            return None;
        }
        out.resize(out.len() + padding, 0);
        out.extend_from_slice(digits);
    }
    Some(out)
}

/// The content of the value with `tag` at the start of `der`, whose length
/// is in one octet, and what follows it.
fn value(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let [first, len @ 0..0x80, rest @ ..] = der else {
        return None;
    };
    if *first != tag {
        return None;
    }
    rest.split_at_checked(usize::from(*len))
}
