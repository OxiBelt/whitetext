use alloc::string::ToString;

use super::hex;
use super::rfc::EXAMPLES;
use crate::cbor::Value;

#[test]
fn rfc_examples() {
    for (notation, digits) in EXAMPLES {
        let value = Value::decode(&hex(digits)).unwrap();
        // What the table writes differently: bignums as numbers, escaped
        // characters, and indicators of indefinite lengths.
        let want = match *notation {
            "18446744073709551616" => "2(h'010000000000000000')",
            "-18446744073709551617" => "3(h'010000000000000000')",
            r#""\u00fc""# => "\"ü\"",
            r#""\u6c34""# => "\"水\"",
            r#""\ud800\udd51""# => "\"\u{10151}\"",
            "(_ h'0102', h'030405')" => "h'0102030405'",
            r#"(_ "strea", "ming")"# => r#""streaming""#,
            "[_ ]" => "[]",
            other => &other.replace("_ ", ""),
        };
        assert_eq!(value.to_string(), want);
    }
}

#[test]
fn text_cannot_break_out() {
    let text = Value::from("a\n\r\t\u{0}\u{1b}\u{7f}\u{85}\"\\é");
    let want = r#""a\n\r\t\u0000\u001b\u007f\u0085\"\\é""#;
    assert_eq!(text.to_string(), want);
    let text = Value::from("\u{2028}\u{2029}\u{202E}\u{2066}\u{200F}\u{61C}\u{2030}");
    let want = "\"\\u2028\\u2029\\u202e\\u2066\\u200f\\u061c\u{2030}\"";
    assert_eq!(text.to_string(), want);
}

#[test]
fn numbers() {
    for (n, want) in [
        (1e20, "100000000000000000000.0"),
        (1e21, "1.0e+21"),
        (-1.25e-5, "-0.0000125"),
        (-1.25e-6, "-1.25e-6"),
        (f64::from_bits(1), "5.0e-324"),
        (0.1, "0.1"),
    ] {
        assert_eq!(Value::from(n).to_string(), want);
    }
    assert_eq!(
        Value::from(-(1i128 << 64)).to_string(),
        "-18446744073709551616"
    );
}
