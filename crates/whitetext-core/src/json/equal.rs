//! Equality of what JSON texts mean, rather than of how they are written.

use super::{Number, Value};

impl Value {
    /// Whether the values are equal as RFC 6902 §4.6 defines it: numbers by
    /// their numeric value ([`Number::is_equivalent`]), strings by their
    /// code points, arrays element by element, and objects by the names and
    /// values of their members in any order.
    ///
    /// `==` also compares how numbers are written and the order of
    /// members.
    ///
    /// ```
    /// use whitetext_core::json::Value;
    ///
    /// let a = Value::parse(br#"{"a": 1, "b": [100]}"#)?;
    /// let b = Value::parse(br#"{"b": [1e2], "a": 1.0}"#)?;
    /// assert!(a.is_equivalent(&b) && a != b);
    /// # Ok::<(), whitetext_core::json::ParseError>(())
    /// ```
    pub fn is_equivalent(&self, other: &Self) -> bool {
        // Nothing takes `u64::MAX` steps.
        equivalent(self, other, &mut { u64::MAX }) == Some(true)
    }
}

impl Number {
    /// Whether the numbers have the same value, however they are written:
    /// `100`, `1e2` and `100.0` are equivalent, and so are `0` and `-0`.
    /// The comparison is exact, with no rounding to a floating-point type.
    /// Only numbers whose exponents have more than 38 digits may be told
    /// apart although their values are the same, if the decimal point is
    /// elsewhere.
    pub fn is_equivalent(&self, other: &Self) -> bool {
        self.0 == other.0 || Decimal::new(&self.0).is_equal(&Decimal::new(&other.0))
    }
}

/// The steps for reading `bytes` bytes: one, and one for every 32 bytes,
/// the size of a [`Value`].
pub(crate) const fn read_steps(bytes: usize) -> usize {
    1 + bytes / 32
}

/// [`Value::is_equivalent`], or `None` if it takes more than `steps` steps,
/// from which those it takes are subtracted.
pub(crate) fn equivalent(a: &Value, b: &Value, steps: &mut u64) -> Option<bool> {
    let mut spend = |bytes| {
        *steps = steps.checked_sub(read_steps(bytes) as u64)?;
        Some(())
    };
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => {
            spend(a.0.len().saturating_add(b.0.len()))?;
            Some(a.is_equivalent(b))
        }
        (Value::String(a), Value::String(b)) if a.len() == b.len() => {
            spend(a.len())?;
            Some(a == b)
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            spend(0)?;
            for (a, b) in a.iter().zip(b) {
                if !equivalent(a, b, steps)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        (Value::Object(a), Value::Object(b)) if a.len() == b.len() => {
            spend(0)?;
            // Names are unique, so as many members with the same names are
            // the same set of names.
            for (name, a) in a.iter() {
                *steps = steps.checked_sub(read_steps(name.len()) as u64)?;
                match b.get(name) {
                    Some(b) if equivalent(a, b, steps)? => {}
                    _ => return Some(false),
                }
            }
            Some(true)
        }
        (Value::Bool(a), Value::Bool(b)) => {
            spend(0)?;
            Some(a == b)
        }
        (a, b) => {
            spend(0)?;
            Some(a.is_null() && b.is_null())
        }
    }
}

/// A number taken apart: `digits × 10^(exponent + shift)`, with the digits
/// from the first to the last that is not zero, or none for zero.
struct Decimal<'a> {
    negative: bool,
    integer: &'a [u8],
    fraction: &'a [u8],
    /// The zeros before the first digit that counts.
    leading: usize,
    /// How many digits count.
    count: usize,
    exponent_negative: bool,
    /// Without leading zeros.
    exponent: &'a str,
    shift: i128,
}

impl<'a> Decimal<'a> {
    /// Takes the text of a [`Number`] apart (RFC 8259 §6).
    fn new(text: &'a str) -> Self {
        let (negative, text) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, ""));
        let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let (integer, fraction) = (integer.as_bytes(), fraction.as_bytes());
        let digits = || integer.iter().chain(fraction);
        let leading = digits().take_while(|d| **d == b'0').count();
        let trailing = digits().rev().take_while(|d| **d == b'0').count();
        let len = integer.len() + fraction.len();
        let (exponent_negative, exponent) = match exponent.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, exponent.strip_prefix('+').unwrap_or(exponent)),
        };
        Self {
            negative,
            integer,
            fraction,
            leading,
            count: len.saturating_sub(leading + trailing),
            exponent_negative,
            exponent: exponent.trim_start_matches('0'),
            shift: trailing as i128 - fraction.len() as i128,
        }
    }

    fn digits(&self) -> impl Iterator<Item = &u8> {
        let digits = self.integer.iter().chain(self.fraction);
        digits.skip(self.leading).take(self.count)
    }

    /// The exponent with the shift, or `None` if it has more digits than
    /// fit.
    fn scale(&self) -> Option<i128> {
        let exponent = match self.exponent {
            "" => 0,
            digits if digits.len() <= 38 => digits.parse::<i128>().ok()?,
            _ => return None,
        };
        let sign = if self.exponent_negative { -1 } else { 1 };
        Some(sign * exponent + self.shift)
    }

    fn is_equal(&self, other: &Self) -> bool {
        if self.count == 0 || other.count == 0 {
            return self.count == other.count;
        }
        let scales = match (self.scale(), other.scale()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => {
                self.exponent_negative == other.exponent_negative
                    && self.exponent == other.exponent
                    && self.shift == other.shift
            }
            _ => false,
        };
        scales
            && self.negative == other.negative
            && self.count == other.count
            && self.digits().eq(other.digits())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(text: &str) -> Number {
        text.parse().unwrap()
    }

    #[test]
    fn numbers_compare_by_value() {
        let classes: &[&[&str]] = &[
            &[
                "0",
                "-0",
                "0.0",
                "-0.00e7",
                "0e99999999999999999999999999999999999999999",
            ],
            &[
                "1", "1.0", "10e-1", "0.1e1", "0.001E+3", "1e0", "1e-0", "1e+00",
            ],
            &["-1", "-1.0", "-0.1e1"],
            &["100", "1e2", "1.00e2", "1000e-1"],
            &["101", "1.01e2", "1010e-1"],
            &["1001"],
            &["11"],
            &["0.1", "1e-1", "0.10"],
            &["0.01"],
            &["9007199254740993", "9007199254740993.0"],
            &["9007199254740992"],
            &["1e400", "10e399"],
            &["1e401"],
            &["-1e400"],
            &["1e-400", "0.1e-399"],
            &[
                "1e10000000000000000000000000000000000000",
                "10e9999999999999999999999999999999999999",
            ],
            &[
                "1e1000000000000000000000000000000000000000",
                "1.0e+01000000000000000000000000000000000000000",
            ],
            // The same value as the next, but for the limit on exponents.
            &["10e99999999999999999999999999999999999999"],
            &["1e100000000000000000000000000000000000000"],
            &["1e-1000000000000000000000000000000000000000"],
            &["1.1e1000000000000000000000000000000000000000"],
        ];
        for (i, class) in classes.iter().enumerate() {
            for (j, other) in classes.iter().enumerate() {
                for a in *class {
                    for b in *other {
                        let equal = number(a).is_equivalent(&number(b));
                        assert_eq!(equal, i == j, "{a} {b}");
                    }
                }
            }
        }
    }

    #[test]
    fn values_compare_by_meaning() {
        let parse = |text: &str| Value::parse(text.as_bytes()).unwrap();
        for (a, b, equal) in [
            ("null", "null", true),
            ("null", "false", false),
            ("true", "true", true),
            ("true", "false", false),
            ("1", "\"1\"", false),
            ("\"\\u00e9\"", "\"é\"", true),
            ("\"é\"", "\"e\\u0301\"", false),
            ("[1,2]", "[1.0,2e0]", true),
            ("[1,2]", "[2,1]", false),
            ("[1,2]", "[1,2,3]", false),
            ("[]", "{}", false),
            (r#"{"a":1,"b":{"c":[]}}"#, r#"{"b":{"c":[]},"a":1}"#, true),
            (r#"{"a":1}"#, r#"{"b":1}"#, false),
            (r#"{"a":1}"#, r#"{"a":1,"b":1}"#, false),
            (r#"{"a":1,"b":2}"#, r#"{"a":1,"b":3}"#, false),
        ] {
            let (a, b) = (parse(a), parse(b));
            assert_eq!(a.is_equivalent(&b), equal, "{a} {b}");
            assert_eq!(b.is_equivalent(&a), equal, "{b} {a}");
        }
    }

    #[test]
    fn comparing_stops_when_the_steps_run_out() {
        let value = Value::parse(br#"{"a": [1, 2, "x"], "b": null}"#).unwrap();
        let mut steps = 100;
        assert_eq!(equivalent(&value, &value, &mut steps), Some(true));
        let taken = 100 - steps;
        // Six values and two names.
        assert_eq!(taken, 8);
        assert_eq!(equivalent(&value, &value, &mut { taken }), Some(true));
        for fewer in 0..taken {
            assert_eq!(equivalent(&value, &value, &mut { fewer }), None);
        }
    }
}
