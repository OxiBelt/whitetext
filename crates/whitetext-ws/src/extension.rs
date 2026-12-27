//! The `Sec-WebSocket-Extensions` field (RFC 6455 §9.1).
//!
//! An extension is named by a token and takes parameters, each a token
//! with an optional value, a token or a quoted string that holds a token
//! once unescaped:
//!
//! ```text
//! extension-list = 1#extension
//! extension = extension-token *( ";" extension-param )
//! extension-param = token [ "=" (token | quoted-string) ]
//! ```
//!
//! A client lists what it offers in order of preference; a request may
//! split the list over several fields, but a response holds at most one
//! (§9.1). Names of extensions and parameters compare without regard to
//! case, as parameter names do in HTTP (RFC 9110 §5.6.6). Which
//! extensions this crate negotiates, and how, is up to their own modules,
//! such as `permessage-deflate` (RFC 7692) in `deflate` with the feature
//! of the same name.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use whitetext_core::HeaderValue;
use whitetext_core::field::{Cursor, InvalidField};

/// A parameter of an extension: a token and, optionally, a value that is
/// a token too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    name: String,
    value: Option<String>,
}

impl Param {
    /// A parameter named `name`, with `value`; fails if either is not a
    /// token.
    pub fn new(name: &str, value: Option<&str>) -> Result<Self, InvalidField> {
        if !is_token(name) || value.is_some_and(|v| !is_token(v)) {
            return Err(InvalidField);
        }
        Ok(Self {
            name: name.into(),
            value: value.map(String::from),
        })
    }

    /// A parameter whose name and value are known to be tokens.
    #[cfg_attr(not(feature = "permessage-deflate"), allow(dead_code))]
    pub(crate) fn known(name: &'static str, value: Option<String>) -> Self {
        debug_assert!(is_token(name) && value.as_deref().is_none_or(is_token));
        Self {
            name: name.into(),
            value,
        }
    }

    /// The name of the parameter.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value of the parameter, unescaped if it was a quoted string.
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }
}

/// An extension named in `Sec-WebSocket-Extensions`, with its parameters
/// in order; a parameter may appear more than once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    name: String,
    params: Vec<Param>,
}

impl Extension {
    /// An extension named `name`, without parameters; fails if `name` is
    /// not a token.
    pub fn new(name: &str) -> Result<Self, InvalidField> {
        if !is_token(name) {
            return Err(InvalidField);
        }
        Ok(Self {
            name: name.into(),
            params: Vec::new(),
        })
    }

    /// An extension whose name is known to be a token.
    #[cfg_attr(not(feature = "permessage-deflate"), allow(dead_code))]
    pub(crate) fn known(name: &'static str) -> Self {
        debug_assert!(is_token(name));
        Self {
            name: name.into(),
            params: Vec::new(),
        }
    }

    /// Adds a parameter.
    pub fn with_param(mut self, param: Param) -> Self {
        self.params.push(param);
        self
    }

    /// The name of the extension.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the extension is named `name`, compared without regard to
    /// case.
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// The parameters, in order.
    pub fn params(&self) -> &[Param] {
        &self.params
    }
}

impl fmt::Display for Extension {
    /// Writes the extension as a list element: the parameters follow
    /// `"; "`, their values without quotes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        for p in &self.params {
            write!(f, "; {}", p.name)?;
            if let Some(v) = &p.value {
                write!(f, "={v}")?;
            }
        }
        Ok(())
    }
}

/// Parses a `Sec-WebSocket-Extensions` field value: a list of extensions
/// whose empty elements are skipped (RFC 9110 §5.6.1). Whitespace may
/// surround `;` and `=`, as the implied linear whitespace of RFC 2616,
/// which RFC 6455 builds on, allows. Fails on anything else that does not
/// follow §9.1, including a quoted value that is not a token.
pub fn parse(value: &[u8]) -> Result<Vec<Extension>, InvalidField> {
    let mut list = Vec::new();
    let mut c = Cursor::new(value);
    c.skip_ows();
    c.list_separator();
    c.skip_ows();
    while !c.is_empty() {
        list.push(extension(&mut c)?);
        c.skip_ows();
        if c.is_empty() {
            break;
        }
        if !c.list_separator() {
            return Err(InvalidField);
        }
        c.skip_ows();
    }
    Ok(list)
}

/// Parses every `Sec-WebSocket-Extensions` value of a request, in order,
/// as one list.
pub fn parse_all<'a>(
    values: impl IntoIterator<Item = &'a HeaderValue>,
) -> Result<Vec<Extension>, InvalidField> {
    let mut list = Vec::new();
    for v in values {
        list.append(&mut parse(v.as_bytes())?);
    }
    Ok(list)
}

/// The field value that lists `extensions`, or `None` for an empty list,
/// which needs no field.
pub fn to_value(extensions: &[Extension]) -> Option<HeaderValue> {
    let mut text = String::new();
    for (i, e) in extensions.iter().enumerate() {
        if i > 0 {
            text.push_str(", ");
        }
        // Writing to a `String` does not fail.
        let _ = write!(text, "{e}");
    }
    if text.is_empty() {
        return None;
    }
    // Tokens, `;`, `=`, `,` and spaces are all valid in a field value.
    HeaderValue::from_bytes(text.as_bytes()).ok()
}

/// One extension, at a token.
fn extension(c: &mut Cursor<'_>) -> Result<Extension, InvalidField> {
    let name = c.token().ok_or(InvalidField)?;
    let mut ext = Extension::new(name)?;
    loop {
        let saved = c.clone();
        c.skip_ows();
        if !c.eat(b';') {
            // Back to the whitespace before a `,` or the end.
            *c = saved;
            return Ok(ext);
        }
        c.skip_ows();
        let name = c.token().ok_or(InvalidField)?;
        let before = c.clone();
        c.skip_ows();
        let value = if c.eat(b'=') {
            c.skip_ows();
            let v = c.token_or_quoted()?.ok_or(InvalidField)?;
            let v = core::str::from_utf8(&v).map_err(|_| InvalidField)?;
            Some(String::from(v))
        } else {
            *c = before;
            None
        };
        ext.params.push(Param::new(name, value.as_deref())?);
    }
}

/// Whether `s` is a token (RFC 9110 §5.6.2).
pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty() && Cursor::new(s.as_bytes()).token() == Some(s)
}

#[cfg(test)]
#[path = "extension_tests.rs"]
mod tests;
