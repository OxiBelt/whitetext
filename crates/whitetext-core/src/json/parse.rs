//! The JSON parser (RFC 8259 §2-§8, by default with the rules of RFC 7493
//! §2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{DuplicateNames, Number, Object, ParseOptions, Value};

/// JSON text that does not parse, with the byte offset where parsing
/// stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    offset: usize,
    reason: &'static str,
}

impl ParseError {
    /// The byte offset in the input where the error was found.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at byte {}: {}", self.offset, self.reason)
    }
}

impl core::error::Error for ParseError {}

pub(super) fn parse(input: &[u8], options: ParseOptions) -> Result<Value, ParseError> {
    let bom = if input.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    let text = core::str::from_utf8(&input[bom..]).map_err(|e| ParseError {
        offset: bom + e.valid_up_to(),
        reason: "not UTF-8",
    })?;
    let mut p = Parser::new(text, options);
    p.skip_ws();
    let value = p.value(0).map_err(|e| ParseError {
        offset: bom + e.offset,
        ..e
    })?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(ParseError {
            offset: bom + p.pos,
            reason: "trailing characters",
        });
    }
    Ok(value)
}

/// A number and nothing else, for `Number::from_str`.
pub(super) fn number(text: &str) -> Result<Number, ParseError> {
    let mut p = Parser::new(text, ParseOptions::new());
    let number = p.number()?;
    if p.pos != p.bytes.len() {
        return Err(p.error("trailing characters"));
    }
    Ok(number)
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    options: ParseOptions,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, options: ParseOptions) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            options,
        }
    }

    fn error(&self, reason: &'static str) -> ParseError {
        ParseError {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8, reason: &'static str) -> Result<(), ParseError> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(reason))
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, ParseError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.error("invalid literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number().map(Value::Number),
            Some(_) => Err(self.error("expected a value")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > self.options.max_depth {
            return Err(self.error("nested too deeply"));
        }
        self.pos += 1;
        let mut object = Object::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(object));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected a member name"));
            }
            let at = self.pos;
            let name = self.string()?;
            self.skip_ws();
            self.expect(b':', "expected ':'")?;
            self.skip_ws();
            let value = self.value(depth)?;
            match self.options.duplicate_names {
                DuplicateNames::Reject => {
                    if !object.try_push(name, value) {
                        return Err(ParseError {
                            offset: at,
                            reason: "duplicate member name",
                        });
                    }
                }
                DuplicateNames::KeepFirst => {
                    object.try_push(name, value);
                }
                DuplicateNames::KeepLast => {
                    object.insert(name, value);
                }
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(object));
                }
                _ => return Err(self.error("expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > self.options.max_depth {
            return Err(self.error("nested too deeply"));
        }
        self.pos += 1;
        let mut array = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(array));
        }
        loop {
            self.skip_ws();
            array.push(self.value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(array));
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
    }

    /// `number = [ minus ] int [ frac ] [ exp ]` (§6).
    fn number(&mut self) -> Result<Number, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(self.error("expected a digit")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("expected a digit after '.'"));
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("expected a digit in the exponent"));
            }
            self.digits();
        }
        Ok(Number(self.text[start..self.pos].into()))
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
    }

    /// A string (§7), with the opening quote at `pos`.
    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // Stops only at ASCII bytes, so the slice is on char boundaries.
            let run = &self.text[start..self.pos];
            if !self.options.noncharacters
                && let Some((at, _)) = run.char_indices().find(|&(_, c)| is_noncharacter(c))
            {
                return Err(ParseError {
                    offset: start + at,
                    reason: "noncharacter in string",
                });
            }
            out.push_str(run);
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    out.push(self.escape()?);
                }
                Some(_) => return Err(self.error("control character in string")),
                None => return Err(self.error("unterminated string")),
            }
        }
    }

    fn escape(&mut self) -> Result<char, ParseError> {
        let c = match self.peek() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                self.pos += 1;
                return self.unicode_escape();
            }
            _ => return Err(self.error("invalid escape")),
        };
        self.pos += 1;
        Ok(c)
    }

    /// `\uXXXX`, or a surrogate pair `\uD8XX\uDCXX` (§7). An unpaired
    /// surrogate is refused (RFC 7493 §2.1) or, if the options say so, read
    /// as U+FFFD, leaving an escape after it to be read on its own.
    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let at = self.pos;
        let first = self.hex4()?;
        let c = match char::from_u32(first) {
            Some(c) => Some(c),
            None => self.low_surrogate().and_then(|low| {
                let high = first.checked_sub(0xD800).filter(|high| *high < 0x400)?;
                self.pos += 6;
                char::from_u32(0x10000 + (high << 10) + low)
            }),
        };
        let reason = match c {
            Some(c) if self.options.noncharacters || !is_noncharacter(c) => return Ok(c),
            Some(_) => "noncharacter in string",
            None if self.options.replace_surrogates => return Ok(char::REPLACEMENT_CHARACTER),
            None => "unpaired surrogate",
        };
        Err(ParseError { offset: at, reason })
    }

    /// The low ten bits of the low surrogate whose escape is next, if one
    /// is, without consuming it.
    fn low_surrogate(&self) -> Option<u32> {
        let digits = self.bytes[self.pos..].strip_prefix(b"\\u")?.get(..4)?;
        let digits = core::str::from_utf8(digits).ok()?;
        // `from_str_radix` takes a sign, but `+` leaves three digits, which
        // are below the surrogates.
        let low = u32::from_str_radix(digits, 16).ok()?;
        low.checked_sub(0xDC00).filter(|low| *low < 0x400)
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut n = 0;
        for _ in 0..4 {
            let d = match self.peek() {
                Some(b @ b'0'..=b'9') => b - b'0',
                Some(b @ b'a'..=b'f') => b - b'a' + 10,
                Some(b @ b'A'..=b'F') => b - b'A' + 10,
                _ => return Err(self.error("expected four hex digits")),
            };
            n = n * 16 + u32::from(d);
            self.pos += 1;
        }
        Ok(n)
    }
}

/// A Unicode noncharacter, which I-JSON refuses (RFC 7493 §2.1).
pub(crate) fn is_noncharacter(c: char) -> bool {
    let c = u32::from(c);
    (0xFDD0..=0xFDEF).contains(&c) || c & 0xFFFE == 0xFFFE
}
