//! Diagnostic notation (RFC 8949 §8).

use core::fmt::{self, Write};

use super::value::Value;

/// Writes the diagnostic notation of RFC 8949 §8, such as
/// `{"a": [1, h'00FF'], 1: 1.5}`, for logs and tests. It has no encoding
/// indicators, and it is not meant to be parsed.
///
/// Control characters, the line and paragraph separators and the
/// characters that change the direction of text are escaped, so data from a
/// peer cannot start a new line in a log or reorder one.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(n) => write!(f, "{n}"),
            Self::Bytes(bytes) => {
                f.write_str("h'")?;
                for b in bytes {
                    write!(f, "{b:02x}")?;
                }
                f.write_char('\'')
            }
            Self::Text(text) => write_text(f, text),
            Self::Array(items) => {
                f.write_char('[')?;
                for (i, item) in items.iter().enumerate() {
                    f.write_str(if i == 0 { "" } else { ", " })?;
                    write!(f, "{item}")?;
                }
                f.write_char(']')
            }
            Self::Map(map) => {
                f.write_char('{')?;
                for (i, (key, value)) in map.iter().enumerate() {
                    f.write_str(if i == 0 { "" } else { ", " })?;
                    write!(f, "{key}: {value}")?;
                }
                f.write_char('}')
            }
            Self::Tag(number, content) => write!(f, "{number}({content})"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Null => f.write_str("null"),
            Self::Undefined => f.write_str("undefined"),
            Self::Simple(simple) => write!(f, "simple({})", simple.value()),
            Self::Float(n) => write_float(f, *n),
        }
    }
}

/// A number with a fraction, so that it differs from an integer, as in
/// Appendix A.
fn write_float(f: &mut fmt::Formatter<'_>, n: f64) -> fmt::Result {
    if n.is_nan() {
        return f.write_str("NaN");
    }
    if n.is_infinite() {
        return f.write_str(if n > 0.0 { "Infinity" } else { "-Infinity" });
    }
    let fraction = |digits: &str| if digits.contains('.') { "" } else { ".0" };
    if n == 0.0 || (1e-5..1e21).contains(&n.abs()) {
        let digits = alloc::format!("{n}");
        return write!(f, "{digits}{}", fraction(&digits));
    }
    let text = alloc::format!("{n:e}");
    let (digits, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let sign = if exponent.starts_with('-') { "" } else { "+" };
    write!(f, "{digits}{}e{sign}{exponent}", fraction(digits))
}

/// Text as a JSON string (RFC 8259 §7), with every character escaped that
/// could change the lines around it.
fn write_text(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    f.write_char('"')?;
    for c in text.chars() {
        match c {
            '"' | '\\' => write!(f, "\\{c}")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            '\u{61C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => write!(f, "\\u{:04x}", u32::from(c))?,
            c if c.is_control() => write!(f, "\\u{:04x}", u32::from(c))?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}
