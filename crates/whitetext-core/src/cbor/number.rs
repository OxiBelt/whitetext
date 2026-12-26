//! Integers, simple values and floating-point numbers of CBOR.

use core::cmp::Ordering;
use core::fmt;

/// An integer of CBOR's major types 0 and 1 (RFC 8949 §3.1): any integer
/// from -2^64 to 2^64-1.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Integer {
    negative: bool,
    /// The value if not negative, or -1 minus the value.
    argument: u64,
}

impl Integer {
    pub(super) const fn new(negative: bool, argument: u64) -> Self {
        Self { negative, argument }
    }

    /// Whether the integer is below zero (major type 1).
    pub const fn is_negative(self) -> bool {
        self.negative
    }

    /// The argument in the encoding: the integer n itself, or -1 - n for a
    /// negative one.
    pub(super) const fn argument(self) -> u64 {
        self.argument
    }

    /// The integer if it fits a `u64`, that is, unless it is negative.
    pub const fn as_u64(self) -> Option<u64> {
        if self.negative {
            None
        } else {
            Some(self.argument)
        }
    }

    /// The integer if it fits an `i64`.
    pub fn as_i64(self) -> Option<i64> {
        i64::try_from(i128::from(self)).ok()
    }
}

impl From<Integer> for i128 {
    fn from(n: Integer) -> Self {
        let argument = Self::from(n.argument);
        if n.negative { -1 - argument } else { argument }
    }
}

macro_rules! from_unsigned {
    ($($t:ty)*) => {$(
        impl From<$t> for Integer {
            fn from(n: $t) -> Self {
                Self::new(false, u64::from(n))
            }
        }
    )*};
}

macro_rules! from_signed {
    ($($t:ty)*) => {$(
        impl From<$t> for Integer {
            fn from(n: $t) -> Self {
                let n = i64::from(n);
                // -1 - n is `!n` in two's complement.
                Self::new(n < 0, if n < 0 { !n } else { n }.unsigned_abs())
            }
        }
    )*};
}

from_unsigned!(u8 u16 u32 u64);
from_signed!(i8 i16 i32 i64);

/// The integer does not fit CBOR's major types 0 and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange;

impl fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("integer outside -2^64..2^64")
    }
}

impl core::error::Error for OutOfRange {}

impl TryFrom<i128> for Integer {
    type Error = OutOfRange;

    fn try_from(n: i128) -> Result<Self, OutOfRange> {
        let argument = if n < 0 { !n } else { n };
        match u64::try_from(argument) {
            Ok(argument) => Ok(Self::new(n < 0, argument)),
            Err(_) => Err(OutOfRange),
        }
    }
}

/// Integers are ordered by value.
impl Ord for Integer {
    fn cmp(&self, other: &Self) -> Ordering {
        i128::from(*self).cmp(&i128::from(*other))
    }
}

impl PartialOrd for Integer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        i128::from(*self).fmt(f)
    }
}

impl fmt::Debug for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Integer({self})")
    }
}

/// A simple value (RFC 8949 §3.3) other than `false`, `true`, `null` and
/// `undefined`, which CBOR has no meaning for yet: 0 to 19 or 32 to 255.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Simple(u8);

impl Simple {
    /// The simple value `value`, or `None` for 20 to 23, which have their
    /// own types, and for the reserved 24 to 31.
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            20..=31 => None,
            _ => Some(Self(value)),
        }
    }

    /// The number of the simple value.
    pub const fn value(self) -> u8 {
        self.0
    }
}

const F64_MANTISSA: u32 = 52;
const F64_MANTISSA_MASK: u64 = (1 << F64_MANTISSA) - 1;

/// Extends a binary16 or binary32 number, given by the parts of its
/// encoding, to binary64. Unlike a cast this keeps the bits of a NaN,
/// extended with zeros at the right (RFC 8949 §4.1).
fn widen(bits: u64, exponent_bits: u32, mantissa_bits: u32) -> f64 {
    let sign = bits >> (exponent_bits + mantissa_bits);
    let max = (1 << exponent_bits) - 1;
    let exponent = (bits >> mantissa_bits) & max;
    let mantissa = bits & ((1 << mantissa_bits) - 1);
    let bias = max >> 1;
    let shift = F64_MANTISSA - mantissa_bits;
    let magnitude = match (exponent, mantissa) {
        (0, 0) => 0,
        (0, _) => {
            // Subnormal: shift the first one bit out to the left.
            let zeros = mantissa.leading_zeros() - (64 - mantissa_bits);
            let exponent = 1023 - bias - u64::from(zeros);
            (exponent << F64_MANTISSA) | ((mantissa << (shift + zeros + 1)) & F64_MANTISSA_MASK)
        }
        (e, _) if e == max => (0x7FF << F64_MANTISSA) | (mantissa << shift),
        (e, _) => ((e + 1023 - bias) << F64_MANTISSA) | (mantissa << shift),
    };
    f64::from_bits((sign << 63) | magnitude)
}

/// The number of a binary16 encoding.
pub(super) fn from_half(bits: u16) -> f64 {
    widen(bits.into(), 5, 10)
}

/// The number of a binary32 encoding.
pub(super) fn from_single(bits: u32) -> f64 {
    widen(bits.into(), 8, 23)
}

/// Encodes a number in a format with these parts, if that is exact: the
/// inverse of [`widen`].
fn narrow(number: f64, exponent_bits: u32, mantissa_bits: u32) -> Option<u64> {
    let bits = number.to_bits();
    let sign = (bits >> 63) << (exponent_bits + mantissa_bits);
    let exponent = (bits >> F64_MANTISSA) & 0x7FF;
    let mantissa = bits & F64_MANTISSA_MASK;
    let max = (1 << exponent_bits) - 1;
    let bias = max >> 1;
    let shift = F64_MANTISSA - mantissa_bits;
    let exact = |n: u64, shift: u32| (n.trailing_zeros() >= shift).then(|| n >> shift);
    let magnitude = match exponent {
        0 if mantissa == 0 => 0,
        // Below the smallest subnormal of the narrower formats.
        0 => return None,
        0x7FF => (max << mantissa_bits) | exact(mantissa, shift)?,
        e if e + bias >= 1023 + max => return None,
        e if e + bias > 1023 => ((e + bias - 1023) << mantissa_bits) | exact(mantissa, shift)?,
        e => {
            // Subnormal in the narrower format.
            let more = u32::try_from(1024 - (e + bias)).ok()?;
            if more > mantissa_bits {
                return None;
            }
            exact(mantissa | (1 << F64_MANTISSA), shift + more)?
        }
    };
    Some(sign | magnitude)
}

/// The shortest encoding of a floating-point number that preserves its
/// value, and the bits of a NaN (RFC 8949 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shortest {
    Half(u16),
    Single(u32),
    Double(u64),
}

pub(super) fn shortest(number: f64) -> Shortest {
    if let Some(bits) = narrow(number, 5, 10).and_then(|b| u16::try_from(b).ok()) {
        Shortest::Half(bits)
    } else if let Some(bits) = narrow(number, 8, 23).and_then(|b| u32::try_from(b).ok()) {
        Shortest::Single(bits)
    } else {
        Shortest::Double(number.to_bits())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn integers() {
        for (n, want) in [
            (Integer::from(0u8), 0),
            (Integer::from(-1i8), -1),
            (Integer::from(i64::MIN), i128::from(i64::MIN)),
            (Integer::from(i64::MAX), i128::from(i64::MAX)),
            (Integer::from(u64::MAX), i128::from(u64::MAX)),
            (Integer::new(true, u64::MAX), -(1 << 64)),
        ] {
            assert_eq!(i128::from(n), want);
            assert_eq!(Integer::try_from(want), Ok(n));
            assert_eq!(n.to_string(), want.to_string());
            assert_eq!(n.as_i64(), i64::try_from(want).ok());
            assert_eq!(n.as_u64(), u64::try_from(want).ok());
            assert_eq!(n.is_negative(), want < 0);
        }
        assert_eq!(Integer::try_from(1i128 << 64), Err(OutOfRange));
        assert_eq!(Integer::try_from(-(1i128 << 64) - 1), Err(OutOfRange));
        assert!(Integer::from(-2) < Integer::from(-1));
        assert!(Integer::new(true, u64::MAX) < Integer::from(0));
    }

    #[test]
    fn simple_values() {
        for n in 0..=255 {
            let valid = !(20..32).contains(&n);
            assert_eq!(Simple::new(n).map(Simple::value), valid.then_some(n));
        }
    }

    /// Every binary16 number: decoded as RFC 8949 Appendix D does, and
    /// encoded back to the same bits.
    #[test]
    fn half_precision() {
        for bits in 0..=u16::MAX {
            let exponent = i32::from((bits >> 10) & 0x1F);
            let mantissa = f64::from(bits & 0x3FF);
            let n = from_half(bits);
            let want = match exponent {
                0 => mantissa * 2f64.powi(-24),
                31 if mantissa == 0.0 => f64::INFINITY,
                31 => f64::NAN,
                _ => (mantissa + 1024.0) * 2f64.powi(exponent - 25),
            };
            assert_eq!(n.is_nan(), want.is_nan());
            assert!(n.is_nan() || n.abs() == want, "{bits:#06x}: {n} {want}");
            assert_eq!(n.is_sign_negative(), bits >> 15 == 1);
            assert_eq!(shortest(n), Shortest::Half(bits));
        }
    }

    #[test]
    fn single_precision() {
        // A stride that visits every exponent with varied mantissas.
        for bits in (0..=u32::MAX).step_by(65_521) {
            let n = from_single(bits);
            let cast = f64::from(f32::from_bits(bits));
            assert!(n.is_nan() && cast.is_nan() || n.to_bits() == cast.to_bits());
            let back = match shortest(n) {
                Shortest::Half(half) => from_half(half),
                Shortest::Single(single) => {
                    assert_eq!(single, bits);
                    n
                }
                Shortest::Double(_) => panic!("{bits:#010x}"),
            };
            assert_eq!(back.to_bits(), n.to_bits());
        }
    }

    #[test]
    fn shortest_is_exact() {
        for (n, want) in [
            (5.5, Shortest::Half(0x4580)),
            (5555.5, Shortest::Single(0x45AD_9C00)),
            (1_000_000.5, Shortest::Single(0x4974_2408)),
            (1.1, Shortest::Double(0x3FF1_9999_9999_999A)),
            (65504.0, Shortest::Half(0x7BFF)),
            (65520.0, Shortest::Single(0x477F_F000)),
            (2f64.powi(-24), Shortest::Half(1)),
            (2f64.powi(-25), Shortest::Single(0x3300_0000)),
            (2f64.powi(-149), Shortest::Single(1)),
            (2f64.powi(-150), Shortest::Double(0x3690_0000_0000_0000)),
            (f64::from(f32::MAX), Shortest::Single(0x7F7F_FFFF)),
            (2f64.powi(128), Shortest::Double(0x47F0_0000_0000_0000)),
            (f64::from_bits(1), Shortest::Double(1)),
        ] {
            assert_eq!(shortest(n), want, "{n}");
        }
        // NaNs shorten only if the bits cut off are zero.
        for (bits, want) in [
            (0x7FF8_0000_0000_0000, Shortest::Half(0x7E00)),
            (0xFFF0_0400_0000_0000, Shortest::Half(0xFC01)),
            (0x7FF8_0000_2000_0000, Shortest::Single(0x7FC0_0001)),
            (
                0x7FF8_0000_0000_0001,
                Shortest::Double(0x7FF8_0000_0000_0001),
            ),
        ] {
            assert_eq!(shortest(f64::from_bits(bits)), want);
        }
    }
}
