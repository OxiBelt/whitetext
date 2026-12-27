use alloc::vec::Vec;

#[cfg(feature = "json")]
mod convert;
mod diagnostic;
mod encoder;
mod rfc;
mod tokens;
mod validity;
mod values;

/// The bytes that hexadecimal digits, with spaces between them, stand for.
fn hex(digits: &str) -> Vec<u8> {
    let digits: Vec<u8> = digits
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}
