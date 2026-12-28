//! Finding the credentials of a request (RFC 10095 §2.4).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::cookie::request_cookies;
use crate::{HeaderName, RequestHead};

/// The schemes whose credentials are derived from a secret and hold no
/// secret: Digest (RFC 7616), HOBA (RFC 7486), Mutual (RFC 8120), SCRAM
/// (RFC 7804) and Concealed (RFC 9729).
const DERIVED_SCHEMES: [&str; 6] = [
    "Digest",
    "HOBA",
    "Mutual",
    "SCRAM-SHA-1",
    "SCRAM-SHA-256",
    "Concealed",
];

/// What of a request is a credential.
///
/// By default `Authorization`, `Proxy-Authorization`, `Cookie`, and the
/// query parameter `access_token` (RFC 6750 §2.3). An API that takes
/// credentials elsewhere names those places. A credential in the content is
/// not found: a server that takes any, such as an `access_token` in a form
/// (RFC 6750 §2.2), refuses such requests itself.
///
/// Whether a credential is well-formed does not count, let alone whether it
/// is valid: an empty or malformed field is one too.
#[derive(Clone, Debug)]
pub struct Detector {
    fields: Vec<HeaderName>,
    params: Vec<String>,
    /// The names of cookies that are credentials; `None` for all cookies.
    cookies: Option<Vec<String>>,
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector {
    /// The places that every server knows.
    pub fn new() -> Self {
        Self {
            fields: Vec::from([HeaderName::AUTHORIZATION, HeaderName::PROXY_AUTHORIZATION]),
            params: Vec::from([String::from("access_token")]),
            cookies: None,
        }
    }

    /// Takes the field `name` as a credential too, such as one with an API
    /// key, or `Signature` (RFC 9421) for a server that tells its clients
    /// by their signatures.
    pub fn with_field(mut self, name: HeaderName) -> Self {
        // `Cookie` is looked into by name.
        if name != HeaderName::COOKIE && !self.fields.contains(&name) {
            self.fields.push(name);
        }
        self
    }

    /// Takes the query parameter `name` as a credential too, compared with
    /// the case it has, after form decoding.
    pub fn with_query_param(mut self, name: &str) -> Self {
        if !self.params.iter().any(|param| param == name) {
            self.params.push(name.into());
        }
        self
    }

    /// Takes only the cookies with these names as credentials, none if
    /// there are no names, for a server whose other cookies identify
    /// nobody.
    pub fn with_cookies<'a>(mut self, names: impl IntoIterator<Item = &'a str>) -> Self {
        self.cookies = Some(names.into_iter().map(String::from).collect());
        self
    }

    /// Whether the request has any credential.
    pub fn detects(&self, head: &RequestHead) -> bool {
        // A `Cookie` field without cookies has no credential to list.
        let any_cookie = self.cookies.is_none() && head.headers.contains(HeaderName::COOKIE);
        any_cookie || self.credentials(head).next().is_some()
    }

    /// The credentials of the request: those of fields in the order of the
    /// configuration, then cookies, then those of the query.
    ///
    /// A client can put any number of them into one request. Pass them by a
    /// [`RateLimit`](super::RateLimit) before revoking them.
    pub fn credentials<'a>(
        &'a self,
        head: &'a RequestHead,
    ) -> impl Iterator<Item = Credential<'a>> + 'a {
        let fields = self.fields.iter().flat_map(move |name| {
            let values = head.headers.get_all(name);
            values.map(move |value| Credential {
                source: Source::Field(name.clone()),
                value: Cow::Borrowed(value.as_bytes()),
            })
        });
        let cookies = request_cookies(&head.headers)
            .filter(|cookie| {
                self.cookies.as_ref().is_none_or(|names| {
                    let mut names = names.iter();
                    names.any(|name| name.as_bytes() == cookie.name())
                })
            })
            .map(|cookie| Credential {
                source: Source::Cookie(cookie.name().into()),
                value: Cow::Borrowed(cookie.value()),
            });
        let query = head.path.as_ref().and_then(|path| path.query());
        let pairs = query.unwrap_or_default().split('&');
        let params = pairs.filter_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = form_decode(name);
            let param = self.params.iter().find(|p| p.as_bytes() == &*name)?;
            Some(Credential {
                source: Source::QueryParam(param.clone()),
                value: form_decode(value),
            })
        });
        fields.chain(cookies).chain(params)
    }
}

/// Where a [`Credential`] was.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// The field of this name.
    Field(HeaderName),
    /// The cookie of this name.
    Cookie(Vec<u8>),
    /// The query parameter of this name.
    QueryParam(String),
}

/// One credential of a request, as the client sent it: nothing says that it
/// is valid. `Debug` hides its value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Credential<'a> {
    source: Source,
    value: Cow<'a, [u8]>,
}

impl Credential<'_> {
    /// Where it was.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The whole value: of a field line, of a cookie, or of a query
    /// parameter, form-decoded.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The authentication scheme, as the client wrote it (compare without
    /// case), of a credential in `Authorization` or `Proxy-Authorization`;
    /// `None` elsewhere, and if the field does not start with a token.
    pub fn scheme(&self) -> Option<&str> {
        self.split().map(|(scheme, _)| scheme)
    }

    /// The value without the scheme and the spaces after it: a `Bearer`
    /// token, say.
    pub fn data(&self) -> &[u8] {
        self.split().map_or(&self.value, |(_, data)| data)
    }

    /// Whether the client derived it from its secret, by a signature or a
    /// message authentication code, so that it does not hold the secret: a
    /// server MAY choose not to revoke the secret then (§2.4.1).
    ///
    /// Known are the schemes `Digest`, `HOBA`, `Mutual`, `SCRAM-SHA-1`,
    /// `SCRAM-SHA-256` and `Concealed`, and the fields `Signature` and
    /// `Signature-Input` (RFC 9421). A weak password is still in danger:
    /// who saw a `Digest` or SCRAM exchange can try passwords against it.
    pub fn is_derived(&self) -> bool {
        if let Source::Field(name) = &self.source
            && matches!(name.as_str(), "signature" | "signature-input")
        {
            return true;
        }
        self.scheme().is_some_and(|scheme| {
            let mut derived = DERIVED_SCHEMES.iter();
            derived.any(|name| name.eq_ignore_ascii_case(scheme))
        })
    }

    /// The credential with a value of its own.
    pub fn into_owned(self) -> Credential<'static> {
        Credential {
            source: self.source,
            value: Cow::Owned(self.value.into_owned()),
        }
    }

    fn split(&self) -> Option<(&str, &[u8])> {
        match &self.source {
            Source::Field(name)
                if *name == HeaderName::AUTHORIZATION
                    || *name == HeaderName::PROXY_AUTHORIZATION => {}
            _ => return None,
        }
        let end = self.value.iter().position(|&b| b == b' ' || b == b'\t');
        let (scheme, data) = self.value.split_at(end.unwrap_or(self.value.len()));
        let valid = crate::token::is_token(scheme);
        let scheme = core::str::from_utf8(scheme).ok().filter(|_| valid)?;
        Some((scheme, data.trim_ascii_start()))
    }
}

impl fmt::Debug for Credential<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Decodes a name or value of a query as the WHATWG URL Standard does for
/// forms: `+` is a space, and a `%` without two digits stays.
fn form_decode(text: &str) -> Cow<'_, [u8]> {
    let text = text.as_bytes();
    if !text.iter().any(|b| matches!(b, b'+' | b'%')) {
        return Cow::Borrowed(text);
    }
    let digit = |i: usize| {
        let digit = text.get(i).map(|&b| char::from(b).to_digit(16));
        digit.flatten().and_then(|digit| u8::try_from(digit).ok())
    };
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while let Some(&byte) = text.get(i) {
        i += 1;
        out.push(match byte {
            b'+' => b' ',
            b'%' => match (digit(i), digit(i + 1)) {
                (Some(high), Some(low)) => {
                    i += 2;
                    high << 4 | low
                }
                _ => byte,
            },
            _ => byte,
        });
    }
    Cow::Owned(out)
}
