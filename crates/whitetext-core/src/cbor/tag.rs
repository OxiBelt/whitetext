//! Tag numbers of RFC 8949 §3.4.

/// A date and time as text (§3.4.1), such as `2013-03-21T20:04:00Z`.
pub const DATE_TIME: u64 = 0;
/// A date and time as seconds since 1970-01-01T00:00Z (§3.4.2).
pub const EPOCH_TIME: u64 = 1;
/// An unsigned integer of any size, as a byte string (§3.4.3).
pub const BIGNUM: u64 = 2;
/// A negative integer of any size: -1 minus the byte string (§3.4.3).
pub const NEGATIVE_BIGNUM: u64 = 3;
/// A decimal fraction, `[e, m]` for m × 10^e (§3.4.4).
pub const DECIMAL_FRACTION: u64 = 4;
/// A bigfloat, `[e, m]` for m × 2^e (§3.4.4).
pub const BIGFLOAT: u64 = 5;
/// Byte strings that become base64url in JSON (§3.4.5.2).
pub const EXPECTED_BASE64URL: u64 = 21;
/// Byte strings that become base64 in JSON (§3.4.5.2).
pub const EXPECTED_BASE64: u64 = 22;
/// Byte strings that become base16 in JSON (§3.4.5.2).
pub const EXPECTED_BASE16: u64 = 23;
/// A byte string holding an encoded CBOR item (§3.4.5.1).
pub const ENCODED_CBOR: u64 = 24;
/// A URI or relative reference (§3.4.5.3).
pub const URI: u64 = 32;
/// Text that is base64url without padding (§3.4.5.3).
pub const BASE64URL: u64 = 33;
/// Text that is base64 (§3.4.5.3).
pub const BASE64: u64 = 34;
/// Text that is a regular expression (RFC 7049 §2.4.4.3).
pub const REGEXP: u64 = 35;
/// Text that is a MIME message (§3.4.5.3).
pub const MIME: u64 = 36;
/// CBOR, to tell it from other formats in a file (§3.4.6): the item means
/// the same without the tag.
pub const SELF_DESCRIBED: u64 = 55799;
